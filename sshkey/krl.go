package sshkey

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"math"
	"slices"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
)

// The key revocation list format of OpenSSH (PROTOCOL.krl).
const (
	krlMagic   = "SSHKRL\n\x00"
	krlVersion = 1

	sectionCertificates = 1
	sectionKeys         = 2
	sectionSHA1         = 3
	sectionSignature    = 4
	sectionSHA256       = 5
	sectionExtension    = 255

	certSerialList   = 0x20
	certSerialRange  = 0x21
	certSerialBitmap = 0x22
	certKeyID        = 0x23
	certExtension    = 0x39

	// The most bits OpenSSH reads in one serial bitmap.
	maxBitmapBits = 16384
)

// RevocationLimits bounds reading a revocation list. A zero field means the
// default.
type RevocationLimits struct {
	// MaxSize is the size of the file, 32 MiB by default.
	MaxSize int
	// MaxRecords is the number of keys, hashes, serial ranges, key ids and
	// authorities together, 4,000,000 by default.
	MaxRecords int
}

func (l RevocationLimits) withDefaults() RevocationLimits {
	if l.MaxSize <= 0 {
		l.MaxSize = 32 << 20
	}
	if l.MaxRecords <= 0 {
		l.MaxRecords = 4_000_000
	}
	return l
}

// ErrRevoked matches, with errors.Is, the error of a key or certificate that a
// revocation list revokes. It also matches onecrypto.ErrPolicy. The error is a
// [*RevokedError], which says why.
var ErrRevoked = errs.New(errs.ErrPolicy, "sshkey: the key is revoked")

// RevocationReason says what in a list revokes a key or certificate.
type RevocationReason int

// The reasons. A key listed in more than one way reports the first of them.
const (
	// RevokedKey: the key is listed in full.
	RevokedKey RevocationReason = iota + 1
	// RevokedSHA1 and RevokedSHA256: the key's fingerprint is listed.
	RevokedSHA1
	RevokedSHA256
	// RevokedSerial and RevokedKeyID: the certificate's serial number or key
	// id is listed for its authority or for any.
	RevokedSerial
	RevokedKeyID
	// RevokedAuthority: the key of the authority that signed is revoked.
	RevokedAuthority
)

// RevokedError is the error of a revoked key or certificate.
type RevokedError struct{ Reason RevocationReason }

func (e *RevokedError) Error() string { return ErrRevoked.Error() }

// Unwrap makes the error match [ErrRevoked].
func (e *RevokedError) Unwrap() error { return ErrRevoked }

type serialRange struct{ lo, hi uint64 }

type revokedCerts struct {
	// ranges is sorted and disjoint once sorted is true.
	ranges     []serialRange
	sorted     bool
	ids        map[string]bool
	extensions []RevocationExtension
}

// RevocationList is an OpenSSH key revocation list (PROTOCOL.krl), the file
// sshd's RevokedKeys and "ssh-keygen -Q" read. The zero value is an empty list.
// To update a list, parse it, add to it, raise Version and marshal it.
//
// The format is not authenticated: get a list over a trusted channel, or sign
// the file with SSHSIG and check that first. A list that cannot be read in full
// is an error, never a partial list, and a caller who has no list because of
// that must treat every key as possibly revoked.
//
// Checks may run concurrently; changes may not run with anything else.
type RevocationList struct {
	// Version numbers the editions of a list.
	Version uint64
	// Generated is when the list was made. Marshal writes the present time for
	// a zero one.
	Generated time.Time
	Comment   string
	// UnverifiedSignature says that the parsed file carried a signature
	// section. OpenSSH no longer writes or accepts these; it was skipped
	// unverified, and Marshal does not write it.
	UnverifiedSignature bool

	// keys holds whole key blobs, sha1s and sha256s their hashes.
	keys, sha1s, sha256s map[string]bool
	// certs is by the key blob of the authority; "" is any authority.
	certs      map[string]*revokedCerts
	extensions []RevocationExtension
	records    int
	// limits are those a parsed list was read with.
	limits RevocationLimits
}

func malformedList(what string) error { return malformed("revocation list: " + what) }

// add puts v in the set and counts it once.
func (l *RevocationList) add(set *map[string]bool, v string) {
	if *set == nil {
		*set = map[string]bool{}
	}
	if !(*set)[v] {
		(*set)[v] = true
		l.records++
	}
}

func (l *RevocationList) authority(blob string) *revokedCerts {
	if l.certs == nil {
		l.certs = map[string]*revokedCerts{}
	}
	c := l.certs[blob]
	if c == nil {
		c = &revokedCerts{sorted: true}
		l.certs[blob] = c
		l.records++
	}
	return c
}

func (l *RevocationList) addRange(c *revokedCerts, lo, hi uint64) {
	// Numbers that extend the last range, as sorted input does, take no room.
	if n := len(c.ranges); n > 0 {
		last := &c.ranges[n-1]
		if lo >= last.lo && (lo <= last.hi || lo-1 == last.hi) {
			last.hi = max(last.hi, hi)
			return
		}
		if lo < last.lo {
			c.sorted = false
		}
	}
	c.ranges = append(c.ranges, serialRange{lo, hi})
	l.records++
}

// listedKey checks a key that a list names. A key of a known type that is
// malformed, or that goes by another name, would never match and so revoke
// nothing: it is refused. A key of a type that is not read here is kept, as no
// login or certificate with such a key is accepted here either.
func listedKey(blob []byte) error {
	typ, err := NewReader(blob).text()
	if err != nil || typ == "" {
		return malformedList("key")
	}
	switch typ {
	case KeyTypeRSA, KeyTypeED25519, KeyTypeECDSAP256, KeyTypeECDSAP384, KeyTypeECDSAP521,
		KeyTypeSKED25519, KeyTypeSKECDSA, KeyTypeDSA:
		if _, err := parseAnyPublicKey(blob); err != nil {
			return malformedList("a " + typ + " key that cannot be read")
		}
	case SignatureRSASHA256, SignatureRSASHA512, SignatureWebAuthn:
		return malformedList("a key under the name of a signature algorithm")
	default:
		if strings.Contains(typ, "-cert-v0") {
			return malformedList("a certificate where a key belongs")
		}
	}
	return nil
}

// ParseRevocationList reads a key revocation list. Unknown sections and
// subsections, unknown critical extensions, serial number zero, reversed
// ranges, fingerprints of the wrong length, keys of a known type that cannot be
// read and key ids that hold a NUL all fail the whole list. Key ids are free
// text in any encoding.
func ParseRevocationList(data []byte, limits RevocationLimits) (*RevocationList, error) {
	limits = limits.withDefaults()
	if len(data) > limits.MaxSize {
		return nil, errs.New(errs.ErrLimit, "sshkey: revocation list too large")
	}
	rest, ok := bytes.CutPrefix(data, []byte(krlMagic))
	if !ok {
		return nil, malformedList("not a list")
	}
	r := NewReader(rest)
	format, err := r.Uint32()
	if err != nil {
		return nil, malformedList("header")
	}
	if format != krlVersion {
		return nil, unsupported("revocation list version")
	}
	l := &RevocationList{limits: limits}
	version, err1 := r.Uint64()
	generated, err2 := r.Uint64()
	_, err3 := r.Uint64() // flags: none are defined
	_, err4 := r.Bytes()  // reserved
	comment, err5 := r.text()
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil {
		return nil, malformedList("header")
	}
	l.Version, l.Comment = version, comment
	if generated != 0 && generated <= math.MaxInt64/2 {
		l.Generated = time.Unix(int64(generated), 0).UTC()
	}
	for r.Len() > 0 {
		typ, err := r.Byte()
		if err != nil {
			return nil, malformedList("section")
		}
		body, err := r.Bytes()
		if err != nil {
			return nil, malformedList("section")
		}
		if typ == sectionSignature {
			// Two strings, and nothing but further signatures may follow.
			if _, err := r.Bytes(); err != nil {
				return nil, malformedList("signature section")
			}
			l.UnverifiedSignature = true
			continue
		}
		if l.UnverifiedSignature {
			return nil, malformedList("a section after the signature")
		}
		s := NewReader(body)
		switch typ {
		case sectionCertificates:
			err = l.readCertificates(s, limits)
		case sectionKeys, sectionSHA1, sectionSHA256:
			err = l.readKeys(s, typ, limits)
		case sectionExtension:
			err = l.readExtension(s, &l.extensions)
		default:
			err = unsupported("revocation list section")
		}
		if err != nil {
			return nil, err
		}
		if l.records > limits.MaxRecords {
			return nil, errTooManyRecords
		}
	}
	for _, c := range l.certs {
		c.normalize()
	}
	return l, nil
}

var errTooManyRecords = errs.New(errs.ErrLimit, "sshkey: too many records in the revocation list")

func (l *RevocationList) readKeys(s *Reader, typ byte, limits RevocationLimits) error {
	if s.Len() == 0 {
		return malformedList("empty section")
	}
	for s.Len() > 0 {
		v, err := s.Bytes()
		if err != nil {
			return malformedList("section")
		}
		switch {
		case typ == sectionKeys:
			if err := listedKey(v); err != nil {
				return err
			}
			l.add(&l.keys, string(v))
		case typ == sectionSHA1 && len(v) == sha1.Size:
			l.add(&l.sha1s, string(v))
		case typ == sectionSHA256 && len(v) == sha256.Size:
			l.add(&l.sha256s, string(v))
		default:
			return malformedList("fingerprint length")
		}
		if l.records > limits.MaxRecords {
			return errTooManyRecords
		}
	}
	return nil
}

// readExtension keeps an extension that need not be understood.
func (l *RevocationList) readExtension(s *Reader, to *[]RevocationExtension) error {
	name, err1 := s.text()
	critical, err2 := s.Byte()
	data, err3 := s.Bytes()
	if err1 != nil || err2 != nil || err3 != nil || s.Len() != 0 {
		return malformedList("extension")
	}
	if critical != 0 {
		return unsupported("critical revocation list extension")
	}
	*to = append(*to, RevocationExtension{name, bytes.Clone(data)})
	l.records++
	return nil
}

func (l *RevocationList) readCertificates(s *Reader, limits RevocationLimits) error {
	ca, err1 := s.Bytes()
	_, err2 := s.Bytes() // reserved
	if err1 != nil || err2 != nil {
		return malformedList("certificate section")
	}
	if len(ca) != 0 {
		if err := listedKey(ca); err != nil {
			return err
		}
	}
	c := l.authority(string(ca))
	for s.Len() > 0 {
		typ, err1 := s.Byte()
		body, err2 := s.Bytes()
		if err1 != nil || err2 != nil {
			return malformedList("certificate subsection")
		}
		b := NewReader(body)
		bad := malformedList("serial numbers")
		switch typ {
		case certSerialList:
			if len(body) == 0 || len(body)%8 != 0 {
				return bad
			}
			for b.Len() > 0 {
				n, err := b.Uint64()
				if err != nil || n == 0 {
					return bad
				}
				l.addRange(c, n, n)
				if l.records > limits.MaxRecords {
					return errTooManyRecords
				}
			}
		case certSerialRange:
			lo, err1 := b.Uint64()
			hi, err2 := b.Uint64()
			if err1 != nil || err2 != nil || b.Len() != 0 || lo == 0 || hi < lo {
				return bad
			}
			l.addRange(c, lo, hi)
		case certSerialBitmap:
			offset, err1 := b.Uint64()
			bits, err2 := b.Mpint()
			if err1 != nil || err2 != nil || b.Len() != 0 || len(bits) > maxBitmapBits/8 {
				return bad
			}
			for i := 0; i < 8*len(bits); i++ {
				if bits[len(bits)-1-i/8]>>(i%8)&1 == 0 {
					continue
				}
				n := offset + uint64(i)
				if n < offset || n == 0 {
					return bad
				}
				l.addRange(c, n, n)
				if l.records > limits.MaxRecords {
					return errTooManyRecords
				}
			}
		case certKeyID:
			if len(body) == 0 {
				return malformedList("key ids")
			}
			for b.Len() > 0 {
				id, err := b.text()
				if err != nil || strings.IndexByte(id, 0) >= 0 {
					return malformedList("key id")
				}
				l.add(&c.ids, id)
				if l.records > limits.MaxRecords {
					return errTooManyRecords
				}
			}
		case certExtension:
			if err := l.readExtension(b, &c.extensions); err != nil {
				return err
			}
		default:
			return unsupported("revocation list certificate subsection")
		}
		if l.records > limits.MaxRecords {
			return errTooManyRecords
		}
	}
	return nil
}

// merged returns the ranges sorted, with those that touch joined.
func merged(ranges []serialRange) []serialRange {
	out := slices.Clone(ranges)
	slices.SortFunc(out, func(a, b serialRange) int {
		switch {
		case a.lo < b.lo:
			return -1
		case a.lo > b.lo:
			return 1
		}
		return 0
	})
	n := 0
	for _, r := range out {
		if n > 0 && (r.lo <= out[n-1].hi || r.lo-1 == out[n-1].hi) {
			out[n-1].hi = max(out[n-1].hi, r.hi)
			continue
		}
		out[n] = r
		n++
	}
	return out[:n]
}

func (c *revokedCerts) normalize() {
	if !c.sorted {
		c.ranges, c.sorted = merged(c.ranges), true
	}
}

func (c *revokedCerts) has(serial uint64) bool {
	if !c.sorted {
		return slices.ContainsFunc(c.ranges, func(r serialRange) bool { return r.lo <= serial && serial <= r.hi })
	}
	i, found := slices.BinarySearchFunc(c.ranges, serial, func(r serialRange, n uint64) int {
		switch {
		case r.hi < n:
			return -1
		case r.lo > n:
			return 1
		}
		return 0
	})
	return found && i < len(c.ranges)
}

var errNoList = errs.New(errs.ErrPolicy, "sshkey: nothing to check, or no revocation list to check it against")

// hasKey returns how a key is listed, or zero.
func (l *RevocationList) hasKey(blob []byte) RevocationReason {
	s1, s256 := sha1.Sum(blob), sha256.Sum256(blob)
	switch {
	case l.keys[string(blob)]:
		return RevokedKey
	case l.sha1s[string(s1[:])]:
		return RevokedSHA1
	case l.sha256s[string(s256[:])]:
		return RevokedSHA256
	}
	return 0
}

// Check returns nil if the list does not revoke the key, and an error that
// matches [ErrRevoked] if it does. Any other error means that no answer could
// be given. A certificate is checked with [RevocationList.CheckCertificate].
func (l *RevocationList) Check(key *PublicKey) error {
	if l == nil || key == nil || len(key.Blob) == 0 {
		return errNoList
	}
	if reason := l.hasKey(key.Blob); reason != 0 {
		return &RevokedError{reason}
	}
	return nil
}

// CheckCertificate is [RevocationList.Check] for a certificate. It is revoked
// if the certified key or the authority's key is, or if its serial number or
// key id is listed for its authority or for any. Serial number zero means
// unnumbered and is never matched by number.
func (l *RevocationList) CheckCertificate(c *Certificate) error {
	if l == nil || c == nil || c.Key == nil || c.SignatureKey == nil {
		return errNoList
	}
	if reason := l.hasKey(c.Key.Blob); reason != 0 {
		return &RevokedError{reason}
	}
	if l.hasKey(c.SignatureKey.Blob) != 0 {
		return &RevokedError{RevokedAuthority}
	}
	for _, ca := range []string{string(c.SignatureKey.Blob), ""} {
		r := l.certs[ca]
		switch {
		case r == nil:
		case c.Serial != 0 && r.has(c.Serial):
			return &RevokedError{RevokedSerial}
		case r.ids[c.KeyID]:
			return &RevokedError{RevokedKeyID}
		}
	}
	return nil
}

// AddExtension adds an extension that a reader may ignore to the list, or with
// a non-nil ca to the section of that authority.
func (l *RevocationList) AddExtension(ca *PublicKey, name string, data []byte) error {
	blob, err := authorityBlob(ca)
	if err != nil {
		return err
	}
	if name == "" || !validName(name) {
		return malformedList("extension name")
	}
	e := RevocationExtension{name, bytes.Clone(data)}
	if ca == nil {
		l.extensions = append(l.extensions, e)
	} else {
		c := l.authority(blob)
		c.extensions = append(c.extensions, e)
	}
	l.records++
	return nil
}

// RevokeFingerprint revokes the plain key whose blob has the SHA-256 hash (32
// bytes) or SHA-1 hash (20 bytes) given.
func (l *RevocationList) RevokeFingerprint(hash []byte) error {
	switch len(hash) {
	case sha256.Size:
		l.add(&l.sha256s, string(hash))
	case sha1.Size:
		l.add(&l.sha1s, string(hash))
	default:
		return malformedList("fingerprint length")
	}
	return nil
}

// RevocationExtension is an extension of a revocation list that a reader need
// not understand. It is not an extension of a certificate, which is an
// [Option].
type RevocationExtension struct {
	Name string
	Data []byte
}

// SerialRange is a run of revoked serial numbers, both ends included.
type SerialRange struct{ First, Last uint64 }

// AuthorityRevocations is what a list revokes of one authority's certificates.
type AuthorityRevocations struct {
	// Authority is the key blob of the authority, or nil for every authority.
	Authority []byte
	// Serials are sorted and do not touch.
	Serials    []SerialRange
	KeyIDs     []string
	Extensions []RevocationExtension
}

// RevocationContents is what a list holds, each kind sorted.
type RevocationContents struct {
	Authorities []AuthorityRevocations
	// Keys are the blobs of the keys listed in full, SHA1 and SHA256 the hashes
	// of the keys listed by fingerprint.
	Keys, SHA1, SHA256 [][]byte
	Extensions         []RevocationExtension
}

func cloneExtensions(in []RevocationExtension) []RevocationExtension {
	var out []RevocationExtension
	for _, e := range in {
		out = append(out, RevocationExtension{e.Name, bytes.Clone(e.Data)})
	}
	return out
}

func blobs(set map[string]bool) [][]byte {
	var out [][]byte
	for _, v := range sortedKeys(set) {
		out = append(out, []byte(v))
	}
	return out
}

// Contents returns a copy of what the list holds.
func (l *RevocationList) Contents() RevocationContents {
	out := RevocationContents{Keys: blobs(l.keys), SHA1: blobs(l.sha1s), SHA256: blobs(l.sha256s), Extensions: cloneExtensions(l.extensions)}
	for _, ca := range sortedKeys(l.certs) {
		c := l.certs[ca]
		a := AuthorityRevocations{KeyIDs: sortedKeys(c.ids), Extensions: cloneExtensions(c.extensions)}
		if ca != "" {
			a.Authority = []byte(ca)
		}
		for _, r := range merged(c.ranges) {
			a.Serials = append(a.Serials, SerialRange{r.lo, r.hi})
		}
		out.Authorities = append(out.Authorities, a)
	}
	return out
}

// RevocationForm says how [RevocationList.RevokeKey] records a key.
type RevocationForm int

// The ways to record a revoked key.
const (
	// WholeKey lists the key itself.
	WholeKey RevocationForm = iota
	// SHA256Fingerprint and SHA1Fingerprint list its hash, which is shorter for
	// an RSA key.
	SHA256Fingerprint
	SHA1Fingerprint
)

// RevokeKey revokes a plain key, and with it every certificate of the key and,
// if it is an authority, every certificate it signed.
func (l *RevocationList) RevokeKey(key *PublicKey, as RevocationForm) error {
	if key == nil || listedKey(key.Blob) != nil {
		return malformedList("key")
	}
	switch as {
	case WholeKey:
		l.add(&l.keys, string(key.Blob))
	case SHA256Fingerprint:
		s := sha256.Sum256(key.Blob)
		l.add(&l.sha256s, string(s[:]))
	case SHA1Fingerprint:
		s := sha1.Sum(key.Blob)
		l.add(&l.sha1s, string(s[:]))
	default:
		return unsupported("way to revoke a key")
	}
	return nil
}

func authorityBlob(ca *PublicKey) (string, error) {
	if ca == nil {
		return "", nil
	}
	if listedKey(ca.Blob) != nil {
		return "", malformedList("authority key")
	}
	return string(ca.Blob), nil
}

// RevokeSerials revokes the certificates of an authority numbered first to
// last, both included. A nil ca means every authority. Zero is not a number.
func (l *RevocationList) RevokeSerials(ca *PublicKey, first, last uint64) error {
	blob, err := authorityBlob(ca)
	if err != nil {
		return err
	}
	if first == 0 || last < first {
		return malformedList("serial numbers")
	}
	l.addRange(l.authority(blob), first, last)
	return nil
}

// RevokeKeyID revokes the certificates of an authority that carry the key id.
// A nil ca means every authority.
func (l *RevocationList) RevokeKeyID(ca *PublicKey, id string) error {
	blob, err := authorityBlob(ca)
	if err != nil {
		return err
	}
	if strings.IndexByte(id, 0) >= 0 {
		return malformedList("key id")
	}
	l.add(&l.authority(blob).ids, id)
	return nil
}

// RevokeCertificate revokes a certificate as "ssh-keygen -k" does: by its
// serial number, or by its key id if it has none, under its authority. Other
// certificates with the same number or id are revoked with it.
func (l *RevocationList) RevokeCertificate(c *Certificate) error {
	if c == nil || c.SignatureKey == nil {
		return malformedList("certificate")
	}
	if c.Serial != 0 {
		return l.RevokeSerials(c.SignatureKey, c.Serial, c.Serial)
	}
	return l.RevokeKeyID(c.SignatureKey, c.KeyID)
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func appendSection(dst []byte, typ byte, body []byte) []byte {
	return AppendString(append(dst, typ), body)
}

// Marshal writes the list, with its extensions. The signature of a parsed list
// is not written. A list over the [RevocationLimits] it was parsed with, or
// over the defaults if it was not parsed, is refused. Records are counted as
// written, with serial numbers that touch joined into one range.
func (l *RevocationList) Marshal() ([]byte, error) {
	if !validName(l.Comment) {
		return nil, malformedList("comment")
	}
	generated := l.Generated
	if generated.IsZero() {
		generated = time.Now()
	}
	limits := l.limits.withDefaults()
	records := l.records
	out := []byte(krlMagic)
	out = binary.BigEndian.AppendUint32(out, krlVersion)
	out = binary.BigEndian.AppendUint64(out, l.Version)
	out = binary.BigEndian.AppendUint64(out, uint64(max(generated.Unix(), 0)))
	out = binary.BigEndian.AppendUint64(out, 0)
	out = AppendString(AppendString(out, ""), l.Comment)
	for _, ca := range sortedKeys(l.certs) {
		c := l.certs[ca]
		var list []byte
		body := AppendString(AppendString(nil, ca), "")
		ranges := merged(c.ranges)
		records -= len(c.ranges) - len(ranges)
		for _, r := range ranges {
			if r.lo == r.hi {
				list = binary.BigEndian.AppendUint64(list, r.lo)
				continue
			}
			body = appendSection(body, certSerialRange, binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, r.lo), r.hi))
		}
		if len(list) != 0 {
			body = appendSection(body, certSerialList, list)
		}
		var ids []byte
		for _, id := range sortedKeys(c.ids) {
			ids = AppendString(ids, id)
		}
		if len(ids) != 0 {
			body = appendSection(body, certKeyID, ids)
		}
		for _, e := range c.extensions {
			body = appendSection(body, certExtension, e.marshal())
		}
		out = appendSection(out, sectionCertificates, body)
	}
	// PROTOCOL.krl 4: the hashes are in numeric order.
	for _, s := range []struct {
		typ byte
		set map[string]bool
	}{{sectionKeys, l.keys}, {sectionSHA1, l.sha1s}, {sectionSHA256, l.sha256s}} {
		var body []byte
		for _, v := range sortedKeys(s.set) {
			body = AppendString(body, v)
		}
		if len(body) != 0 {
			out = appendSection(out, s.typ, body)
		}
	}
	for _, e := range l.extensions {
		out = appendSection(out, sectionExtension, e.marshal())
	}
	if records > limits.MaxRecords {
		return nil, errTooManyRecords
	}
	if len(out) > limits.MaxSize {
		return nil, errs.New(errs.ErrLimit, "sshkey: revocation list too large")
	}
	return out, nil
}

// marshal writes the body of an extension that is not critical.
func (e RevocationExtension) marshal() []byte {
	return AppendString(append(AppendString(nil, e.Name), 0), e.Data)
}
