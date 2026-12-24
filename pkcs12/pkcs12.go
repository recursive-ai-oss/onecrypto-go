// Package pkcs12 reads and writes PKCS #12 files (RFC 7292), also called PFX
// files: private keys and certificates protected by a password.
//
// It reads files with password integrity, by HMAC or by PBMAC1 (RFC 9579),
// and any number of keys, certificates, revocation lists and secrets with
// their friendly names and local key identifiers. Files with public-key
// integrity or privacy are not read.
//
// The integrity of a file is checked before anything in it is decrypted or
// read. New files use AES, SHA-256 and random salts; triple DES and RC2 are read
// and never written.
//
// A [File] holds private keys and secrets: do not log it.
package pkcs12

import (
	"crypto"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"hash"
	"slices"
	"unicode/utf16"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/pbe"
	"recursiveai.org/go/onecrypto/internal/spkid"
	"recursiveai.org/go/onecrypto/pkcs8"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

var (
	oidData          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidEncryptedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 6}

	oidKeyBag          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 1}
	oidShroudedKeyBag  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 2}
	oidCertBag         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 3}
	oidCRLBag          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 4}
	oidSecretBag       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 5}
	oidSafeContentsBag = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 6}

	oidX509Certificate = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 22, 1}
	oidX509CRL         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 23, 1}
	oidFriendlyName    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 20}
	oidLocalKeyID      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 21}
)

var macHashes = []struct {
	hash    crypto.Hash
	oid     asn1.ObjectIdentifier
	newHash func() hash.Hash
}{
	{crypto.SHA1, asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}, sha1.New},
	{crypto.SHA224, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 4}, sha256.New224},
	{crypto.SHA256, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}, sha256.New},
	{crypto.SHA384, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}, sha512.New384},
	{crypto.SHA512, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}, sha512.New},
}

// The HMAC identifiers of RFC 8018 B.1, for PBMAC1.
var hmacOIDs = []struct {
	hash crypto.Hash
	oid  asn1.ObjectIdentifier
}{
	{crypto.SHA1, asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 7}},
	{crypto.SHA224, asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 8}},
	{crypto.SHA256, asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}},
	{crypto.SHA384, asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 10}},
	{crypto.SHA512, asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 11}},
}

// MACType says how the integrity of a file is protected.
type MACType int

// The kinds of integrity protection.
const (
	// NoMAC means the file has none: nothing shows whether it was altered.
	NoMAC MACType = iota
	// HMAC is the MAC of RFC 7292 with its own key derivation.
	HMAC
	// PBMAC1 is the MAC of RFC 9579.
	PBMAC1
)

// Attributes are the bag attributes this package reads and writes.
type Attributes struct {
	// FriendlyName is a display name (RFC 2985 5.5.1), empty when absent.
	FriendlyName string
	// LocalKeyID ties a certificate to its key, nil when absent.
	LocalKeyID []byte
}

// Key is a private key bag.
type Key struct {
	Attributes
	Info *pkcs8.PrivateKeyInfo
	// Unshrouded marks a key that sat unprotected in the file: in a key bag
	// that neither it nor its safe encrypted. Writing such a key stores it in
	// the clear; set it to false to protect the key.
	Unshrouded bool
}

// Certificate is a certificate bag, holding the certificate as it is stored.
type Certificate struct {
	Attributes
	Raw []byte
}

// CRL is a certificate revocation list bag.
type CRL struct {
	Attributes
	Raw []byte
}

// Secret is a secret bag.
type Secret struct {
	Attributes
	Type asn1.ObjectIdentifier
	// Value is the complete encoding of the secret value.
	Value []byte `json:"-"`
}

// String does not show the value, so that printing or logging does not leak it.
func (Secret) String() string { return "pkcs12.Secret" }

// GoString does the same for %#v.
func (v Secret) GoString() string { return v.String() }

// File is the content of a PKCS #12 file, with nested safe contents
// flattened.
type File struct {
	Keys         []*Key
	Certificates []*Certificate
	CRLs         []*CRL
	Secrets      []*Secret
	// MAC says how the file that was read was protected.
	MAC MACType
	// Warnings says what was weak or legacy in the protection of the file that
	// was read: the decisions of policy.Standard that are not Accepted.
	// Reading enforces none of them, so one may be Rejected.
	Warnings []policy.Decision
}

// CertificateFor returns the certificate of a key: one holding the key's public
// key, preferably the one with the same local key identifier. The identifier
// alone decides only for a key whose public key cannot be worked out. It
// returns nil when there is none.
func (f *File) CertificateFor(k *Key) *Certificate {
	var want string
	if spki, err := k.Info.MarshalPublicKey(); err == nil {
		if p, err := pkix.ParsePublicKeyInfo(spki); err == nil {
			want = spkid.Of(p)
		}
	}
	var first *Certificate
	for _, c := range f.Certificates {
		sameID := len(k.LocalKeyID) > 0 && slices.Equal(c.LocalKeyID, k.LocalKeyID)
		if want == "" {
			if sameID {
				return c
			}
			continue
		}
		if p, err := pkix.ParseCertificate(c.Raw, nil); err != nil || spkid.Of(p.PublicKey) != want {
			continue
		}
		if sameID {
			return c
		}
		if first == nil {
			first = c
		}
	}
	return first
}

// Decode reads a file that holds one key and returns it with its certificate
// and the other certificates, in the order stored: what [Marshal] wrote. It
// checks what [Parse] checks and validates no certificate. cert is nil when the
// file holds none for the key. A file with several keys or none, or with a
// certificate crypto/x509 cannot read, is an error matching
// onecrypto.ErrUnsupported: read it with [Parse]. A nil opts means the
// defaults.
func Decode(data, password []byte, opts *ParseOptions) (key crypto.PrivateKey, cert *x509.Certificate, chain []*x509.Certificate, err error) {
	f, err := Parse(data, password, opts)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(f.Keys) != 1 {
		return nil, nil, nil, errs.New(errs.ErrUnsupported, "pkcs12: the file does not hold exactly one key; read it with Parse")
	}
	if key, err = f.Keys[0].Info.Key(); err != nil {
		return nil, nil, nil, err
	}
	leaf := f.CertificateFor(f.Keys[0])
	for _, c := range f.Certificates {
		x, err := x509.ParseCertificate(c.Raw)
		if err != nil {
			return nil, nil, nil, errs.Wrap(errs.ErrUnsupported, "pkcs12: a certificate crypto/x509 cannot read; read the file with Parse", err)
		}
		if c == leaf {
			cert = x
		} else {
			chain = append(chain, x)
		}
	}
	return key, cert, chain, nil
}

// New returns a File holding one key, its certificate and the chain above it.
// The certificate may be nil.
func New(key crypto.PrivateKey, cert *x509.Certificate, chain []*x509.Certificate) (*File, error) {
	info, err := pkcs8.New(key, false)
	if err != nil {
		return nil, err
	}
	k := &Key{Info: info}
	f := &File{Keys: []*Key{k}}
	if cert != nil {
		// The identifier only has to match between the two bags.
		id := sha1.Sum(cert.Raw)
		k.LocalKeyID = id[:]
		f.Certificates = append(f.Certificates, &Certificate{Attributes: Attributes{LocalKeyID: id[:]}, Raw: cert.Raw})
	}
	for _, c := range chain {
		if c == nil {
			return nil, errs.New(errs.ErrFormat, "pkcs12: nil certificate in the chain")
		}
		f.Certificates = append(f.Certificates, &Certificate{Raw: c.Raw})
	}
	return f, nil
}

// ParseOptions bounds the work done on a file and says what is accepted. The zero
// value, and a nil pointer, have the default limits and require a MAC.
type ParseOptions struct {
	// Limits bounds parsing and key derivation. The file chooses its
	// derivation cost, by default up to about a minute and 2 GiB; lower
	// MaxPBKDF2Iterations, MaxScryptWork and MaxKDFMemory for files from
	// others.
	Limits policy.Limits
	// AllowNoMAC accepts a file without integrity protection, whose content
	// anyone could have altered.
	AllowNoMAC bool

	total *pbe.Total // see pbe.PKCS12
}

func (o ParseOptions) decode(limits policy.Limits, data []byte) (der.Element, error) {
	if int64(len(data)) > limits.MaxContentSize {
		return der.Element{}, errs.New(errs.ErrLimit, "pkcs12: file too large")
	}
	e, err := der.Options{MaxDepth: limits.MaxDepth, MaxElements: limits.MaxElements}.Decode(data)
	if err != nil {
		return der.Element{}, errs.Wrap(errs.ErrFormat, "pkcs12: malformed file", err)
	}
	return e, nil
}

func malformed(what string) error { return errs.New(errs.ErrFormat, "pkcs12: malformed "+what) }

func children(e der.Element, min, max int) ([]der.Element, error) {
	if !e.IsUniversal(der.TagSequence) {
		return nil, malformed("file")
	}
	f, err := e.Children()
	if err != nil {
		return nil, errs.Wrap(errs.ErrFormat, "pkcs12: malformed file", err)
	}
	if len(f) < min || len(f) > max {
		return nil, malformed("file")
	}
	return f, nil
}

func octets(e der.Element) ([]byte, error) {
	if !e.IsUniversal(der.TagOctetString) {
		return nil, malformed("file")
	}
	b, err := e.OctetString()
	if err != nil {
		return nil, malformed("file")
	}
	return b, nil
}

func objectID(e der.Element) (asn1.ObjectIdentifier, error) {
	if !e.IsUniversal(der.TagOID) {
		return nil, malformed("file")
	}
	id, err := e.OID()
	if err != nil {
		return nil, malformed("file")
	}
	return id, nil
}

func explicit(e der.Element) (der.Element, error) {
	if !e.IsContext(0) {
		return der.Element{}, malformed("file")
	}
	x, err := e.Explicit()
	if err != nil {
		return der.Element{}, malformed("file")
	}
	return x, nil
}

// contentInfo reads SEQUENCE { contentType, [0] content }.
func contentInfo(e der.Element) (asn1.ObjectIdentifier, der.Element, error) {
	f, err := children(e, 2, 2)
	if err != nil {
		return nil, der.Element{}, err
	}
	id, err := objectID(f[0])
	if err != nil {
		return nil, der.Element{}, err
	}
	x, err := explicit(f[1])
	return id, x, err
}

// outer reads the PFX and returns the content of the authenticated safe and
// the MacData element, if any.
func (o ParseOptions) outer(limits policy.Limits, data []byte) (authSafe []byte, mac *der.Element, err error) {
	e, err := o.decode(limits, data)
	if err != nil {
		return nil, nil, err
	}
	f, err := children(e, 2, 3)
	if err != nil {
		return nil, nil, err
	}
	// RFC 7292 4: the version is 3.
	if v, err := f[0].Int64(); err != nil || !f[0].IsUniversal(der.TagInteger) {
		return nil, nil, malformed("version")
	} else if v != 3 {
		return nil, nil, errs.New(errs.ErrUnsupported, "pkcs12: unsupported version")
	}
	id, content, err := contentInfo(f[1])
	if err != nil {
		return nil, nil, err
	}
	if !id.Equal(oidData) {
		return nil, nil, errs.New(errs.ErrUnsupported, "pkcs12: only password integrity is supported")
	}
	if authSafe, err = octets(content); err != nil {
		return nil, nil, err
	}
	if len(f) == 3 {
		mac = &f[2]
	}
	return authSafe, mac, nil
}

// macData is MacData of RFC 7292 4.
type macData struct {
	algorithm  pkix.AlgorithmIdentifier
	digest     []byte
	salt       []byte
	iterations int64
}

func parseMAC(e der.Element) (macData, error) {
	m := macData{iterations: 1}
	f, err := children(e, 2, 3)
	if err != nil {
		return m, err
	}
	info, err := children(f[0], 2, 2)
	if err != nil {
		return m, err
	}
	if m.algorithm, err = pkix.ParseAlgorithmIdentifier(info[0]); err != nil {
		return m, malformed("MAC algorithm")
	}
	if m.digest, err = octets(info[1]); err != nil {
		return m, err
	}
	if m.salt, err = octets(f[1]); err != nil {
		return m, err
	}
	if len(f) == 3 {
		if !f[2].IsUniversal(der.TagInteger) || len(f[2].Content) == 0 || f[2].Content[0]&0x80 != 0 {
			return m, malformed("MAC iteration count")
		}
		if len(f[2].Content) > 8 {
			return m, errs.New(errs.ErrLimit, "pkcs12: iteration count too large")
		}
		if m.iterations, err = f[2].Int64(); err != nil || m.iterations < 1 {
			return m, malformed("MAC iteration count")
		}
	}
	return m, nil
}

// verifyMAC checks the MAC over authSafe. For a MAC of RFC 7292 it returns the
// password encoding that fits, which the rest of the file then uses.
func verifyMAC(meter *pbe.Meter, m macData, authSafe, password []byte) (MACType, []byte, error) {
	if m.algorithm.Algorithm.Equal(pbe.OIDPBMAC1) {
		return PBMAC1, nil, verifyPBMAC1(meter, m, authSafe, password)
	}
	i := 0
	for i < len(macHashes) && !macHashes[i].oid.Equal(m.algorithm.Algorithm) {
		i++
	}
	if i == len(macHashes) || !m.algorithm.HasNullOrNoParameters() {
		return HMAC, nil, errs.New(errs.ErrUnsupported, "pkcs12: unsupported MAC algorithm")
	}
	newHash := macHashes[i].newHash
	if macHashes[i].hash == crypto.SHA1 {
		meter.Flag(policy.SHA1)
	}
	if err := meter.Salt(m.salt); err != nil {
		return HMAC, nil, err
	}
	if err := meter.Iterations(m.iterations); err != nil {
		return HMAC, nil, err
	}
	candidates, err := pbe.BMPPasswords(password)
	if err != nil {
		return HMAC, nil, err
	}
	for _, bmp := range candidates {
		key := pbe.P12Derive(newHash, bmp, m.salt, pbe.P12MAC, m.iterations, newHash().Size())
		h := hmac.New(newHash, key)
		h.Write(authSafe)
		clear(key)
		if hmac.Equal(h.Sum(nil), m.digest) {
			return HMAC, bmp, nil
		}
	}
	return HMAC, nil, pbe.ErrDecrypt
}

// verifyPBMAC1 is RFC 9579. The salt and iteration count of MacData are
// ignored, as section 4 requires.
func verifyPBMAC1(meter *pbe.Meter, m macData, authSafe, password []byte) error {
	bad := malformed("PBMAC1 parameters")
	e, err := der.Options{}.Decode(m.algorithm.Parameters)
	if err != nil {
		return bad
	}
	f, err := children(e, 2, 2)
	if err != nil {
		return bad
	}
	kdf, err := pkix.ParseAlgorithmIdentifier(f[0])
	if err != nil {
		return bad
	}
	scheme, err := pkix.ParseAlgorithmIdentifier(f[1])
	if err != nil {
		return bad
	}
	var newHash func() hash.Hash
	for _, h := range hmacOIDs {
		if h.oid.Equal(scheme.Algorithm) {
			if h.hash == crypto.SHA1 {
				meter.Flag(policy.SHA1)
			}
			for _, mh := range macHashes {
				if mh.hash == h.hash {
					newHash = mh.newHash
				}
			}
		}
	}
	if newHash == nil || !kdf.Algorithm.Equal(pbe.OIDPBKDF2) {
		return errs.New(errs.ErrUnsupported, "pkcs12: unsupported PBMAC1 algorithms")
	}
	p, err := pbe.ParsePBKDF2(meter, kdf.Parameters)
	if err != nil {
		return err
	}
	// RFC 9579 5: the key length is stated. A short key would make the MAC
	// easy to forge.
	if p.KeyLength < 20 || p.KeyLength > 64 {
		return bad
	}
	key, err := p.Key(password, p.KeyLength)
	if err != nil {
		return err
	}
	defer clear(key)
	h := hmac.New(newHash, key)
	h.Write(authSafe)
	if !hmac.Equal(h.Sum(nil), m.digest) {
		return pbe.ErrDecrypt
	}
	return nil
}

// Parse reads a PKCS #12 file, DER or BER, and checks and decrypts all of it.
//
// password is UTF-8. A nil or empty password stands for the empty password,
// whose two encodings are both tried. A wrong password and altered data give
// the same error, which matches both onecrypto.ErrPassphrase and
// onecrypto.ErrTampered. A file without a MAC is refused with an error
// matching onecrypto.ErrPolicy unless [ParseOptions.AllowNoMAC] is set.
//
// Key derivation is bounded by MaxPBKDF2Iterations and MaxScryptWork, summed
// over the whole file, and by MaxKDFMemory and MaxSaltSize; the structure by
// MaxSafes, MaxBags and MaxSafeNesting.
func Parse(data, password []byte, opts *ParseOptions) (*File, error) {
	var o ParseOptions
	if opts != nil {
		o = *opts
	}
	return o.parse(data, password)
}

func init() {
	pbe.PKCS12 = func(data, password []byte, l policy.Limits, total *pbe.Total) (any, error) {
		return ParseOptions{Limits: l, total: total}.parse(data, password)
	}
}

func (o ParseOptions) parse(data, password []byte) (*File, error) {
	meter := pbe.NewMeter(o.Limits)
	meter.Total = o.total
	limits := meter.Limits
	if int64(len(data)) > limits.MaxContentSize {
		return nil, errs.New(errs.ErrLimit, "pkcs12: file too large")
	}
	data = slices.Clone(data)
	authSafe, macElement, err := o.outer(limits, data)
	if err != nil {
		return nil, err
	}
	if password == nil {
		password = []byte{}
	}
	r := &reader{o: o, meter: meter, file: &File{}, password: pbe.Password{UTF8: password}}
	if macElement != nil {
		m, err := parseMAC(*macElement)
		if err != nil {
			return nil, err
		}
		r.file.MAC, r.password.BMP, err = verifyMAC(meter, m, authSafe, password)
		if err != nil {
			return nil, err
		}
	} else if !o.AllowNoMAC {
		return nil, errs.New(errs.ErrPolicy, "pkcs12: the file has no MAC")
	}

	e, err := o.decode(limits, authSafe)
	if err != nil {
		return nil, err
	}
	safes, err := children(e, 0, limits.MaxElements)
	if err != nil {
		return nil, err
	}
	if len(safes) > limits.MaxSafes {
		return nil, errs.New(errs.ErrLimit, "pkcs12: too many safes")
	}
	for _, s := range safes {
		if err := r.safe(s); err != nil {
			return nil, err
		}
	}
	r.file.Warnings = meter.Warnings
	return r.file, nil
}

type reader struct {
	o        ParseOptions
	meter    *pbe.Meter
	password pbe.Password
	file     *File
	bags     int
	// encrypted says that the safe being read was encrypted.
	encrypted bool
}

func (r *reader) safe(e der.Element) error {
	id, content, err := contentInfo(e)
	if err != nil {
		return err
	}
	var safeContents []byte
	r.encrypted = id.Equal(oidEncryptedData)
	switch {
	case id.Equal(oidData):
		if safeContents, err = octets(content); err != nil {
			return err
		}
	case id.Equal(oidEncryptedData):
		alg, ct, err := encryptedData(content)
		if err != nil {
			return err
		}
		safeContents, err = pbe.Decrypt(r.meter, alg, ct, r.password, func(p []byte) bool {
			s, err := r.o.decode(r.meter.Limits, p)
			return err == nil && s.IsUniversal(der.TagSequence)
		})
		if err != nil {
			return err
		}
	default:
		return errs.New(errs.ErrUnsupported, "pkcs12: only password privacy is supported")
	}
	s, err := r.o.decode(r.meter.Limits, safeContents)
	if err != nil {
		return err
	}
	return r.safeContents(s)
}

// encryptedData reads EncryptedData (RFC 5652 8).
func encryptedData(e der.Element) (pkix.AlgorithmIdentifier, []byte, error) {
	var alg pkix.AlgorithmIdentifier
	bad := malformed("encrypted safe")
	f, err := children(e, 2, 3)
	if err != nil {
		return alg, nil, bad
	}
	info, err := children(f[1], 3, 3)
	if err != nil {
		return alg, nil, bad
	}
	if alg, err = pkix.ParseAlgorithmIdentifier(info[1]); err != nil {
		return alg, nil, bad
	}
	c := info[2]
	if !c.IsContext(0) {
		return alg, nil, bad
	}
	if !c.Constructed {
		return alg, c.Content, nil
	}
	parts, err := c.Children()
	if err != nil {
		return alg, nil, bad
	}
	var ct []byte
	for _, p := range parts {
		b, err := octets(p)
		if err != nil {
			return alg, nil, bad
		}
		ct = append(ct, b...)
	}
	return alg, ct, nil
}

// safeContents reads the bags in order. Nested safe contents are kept on a
// stack of our own, so that nesting in the input never becomes recursion.
func (r *reader) safeContents(e der.Element) error {
	limits := r.meter.Limits
	top, err := children(e, 0, limits.MaxElements)
	if err != nil {
		return err
	}
	stack := [][]der.Element{top}
	for len(stack) > 0 {
		level := stack[len(stack)-1]
		if len(level) == 0 {
			stack = stack[:len(stack)-1]
			continue
		}
		stack[len(stack)-1] = level[1:]
		if r.bags++; r.bags > limits.MaxBags {
			return errs.New(errs.ErrLimit, "pkcs12: too many bags")
		}
		f, err := children(level[0], 2, 3)
		if err != nil {
			return err
		}
		id, err := objectID(f[0])
		if err != nil {
			return err
		}
		value, err := explicit(f[1])
		if err != nil {
			return err
		}
		var a Attributes
		if len(f) == 3 {
			if a, err = attributes(f[2]); err != nil {
				return err
			}
		}
		if id.Equal(oidSafeContentsBag) {
			if len(stack) >= limits.MaxSafeNesting {
				return errs.New(errs.ErrLimit, "pkcs12: safe contents nested too deeply")
			}
			nested, err := children(value, 0, limits.MaxElements)
			if err != nil {
				return err
			}
			stack = append(stack, nested)
			continue
		}
		if err := r.bag(id, value, a); err != nil {
			return err
		}
	}
	return nil
}

func (r *reader) bag(id asn1.ObjectIdentifier, value der.Element, a Attributes) error {
	options := r.meter.Limits
	switch {
	case id.Equal(oidKeyBag):
		info, err := pkcs8.Parse(value.Raw, options)
		if err != nil {
			return err
		}
		r.file.Keys = append(r.file.Keys, &Key{Attributes: a, Info: info, Unshrouded: !r.encrypted})
	case id.Equal(oidShroudedKeyBag):
		f, err := children(value, 2, 2)
		if err != nil {
			return err
		}
		alg, err := pkix.ParseAlgorithmIdentifier(f[0])
		if err != nil {
			return malformed("key bag")
		}
		ct, err := octets(f[1])
		if err != nil {
			return err
		}
		var info *pkcs8.PrivateKeyInfo
		out, err := pbe.Decrypt(r.meter, alg, ct, r.password, func(p []byte) bool {
			var err error
			info, err = pkcs8.Parse(p, options)
			return err == nil
		})
		clear(out)
		if err != nil {
			return err
		}
		r.file.Keys = append(r.file.Keys, &Key{Attributes: a, Info: info})
	case id.Equal(oidCertBag), id.Equal(oidCRLBag):
		f, err := children(value, 2, 2)
		if err != nil {
			return err
		}
		kind, err := objectID(f[0])
		if err != nil {
			return err
		}
		v, err := explicit(f[1])
		if err != nil {
			return err
		}
		crl := id.Equal(oidCRLBag)
		if want := oidX509Certificate; !crl && !kind.Equal(want) || crl && !kind.Equal(oidX509CRL) {
			return errs.New(errs.ErrUnsupported, "pkcs12: unsupported certificate or CRL type")
		}
		raw, err := octets(v)
		if err != nil {
			return err
		}
		// The value has to be one SEQUENCE; its fields are for its reader.
		if s, err := r.o.decode(r.meter.Limits, raw); err != nil || !s.IsUniversal(der.TagSequence) {
			return malformed("certificate or CRL bag")
		}
		if crl {
			r.file.CRLs = append(r.file.CRLs, &CRL{Attributes: a, Raw: raw})
		} else {
			r.file.Certificates = append(r.file.Certificates, &Certificate{Attributes: a, Raw: raw})
		}
	case id.Equal(oidSecretBag):
		f, err := children(value, 2, 2)
		if err != nil {
			return err
		}
		kind, err := objectID(f[0])
		if err != nil {
			return err
		}
		v, err := explicit(f[1])
		if err != nil {
			return err
		}
		r.file.Secrets = append(r.file.Secrets, &Secret{Attributes: a, Type: kind, Value: v.Raw})
	default:
		return errs.New(errs.ErrUnsupported, "pkcs12: unsupported bag type "+id.String())
	}
	return nil
}

// maxAttributes bounds the attributes of one bag.
const maxAttributes = 64

func attributes(e der.Element) (Attributes, error) {
	var a Attributes
	bad := malformed("bag attributes")
	if !e.IsUniversal(der.TagSet) {
		return a, bad
	}
	list, err := e.Children()
	if err != nil || len(list) > maxAttributes {
		return a, bad
	}
	for _, item := range list {
		f, err := children(item, 2, 2)
		if err != nil || !f[1].IsUniversal(der.TagSet) {
			return a, bad
		}
		id, err := objectID(f[0])
		if err != nil {
			return a, bad
		}
		name, local := id.Equal(oidFriendlyName), id.Equal(oidLocalKeyID)
		if !name && !local {
			continue
		}
		values, err := f[1].Children()
		if err != nil || len(values) != 1 {
			return a, bad
		}
		v := values[0]
		if local {
			if a.LocalKeyID != nil {
				return a, bad
			}
			if a.LocalKeyID, err = octets(v); err != nil {
				return a, bad
			}
			continue
		}
		if a.FriendlyName != "" || !v.IsUniversal(der.TagBMPString) || v.Constructed || len(v.Content)%2 != 0 {
			return a, bad
		}
		u := make([]uint16, len(v.Content)/2)
		for i := range u {
			u[i] = uint16(v.Content[2*i])<<8 | uint16(v.Content[2*i+1])
		}
		a.FriendlyName = string(utf16.Decode(u))
	}
	return a, nil
}

// Outline is what can be said about a file without its password.
type Outline struct {
	MAC MACType
	// MACHash and MACIterations describe a MAC of type HMAC.
	MACHash       crypto.Hash
	MACIterations int
	// SafeAlgorithms lists the encryption algorithms of the encrypted safes.
	SafeAlgorithms []asn1.ObjectIdentifier
	// KeyAlgorithms lists those of the encrypted keys that are in safes which
	// are not themselves encrypted.
	KeyAlgorithms []asn1.ObjectIdentifier
}

// Inspect reads the outline of a file. Nothing is verified, so it must not be
// trusted. A zero limits means the default limits.
func Inspect(data []byte, limits policy.Limits) (*Outline, error) {
	var o ParseOptions
	limits = limits.WithDefaults()
	authSafe, macElement, err := o.outer(limits, data)
	if err != nil {
		return nil, err
	}
	out := &Outline{}
	if macElement != nil {
		m, err := parseMAC(*macElement)
		if err != nil {
			return nil, err
		}
		out.MAC = PBMAC1
		if !m.algorithm.Algorithm.Equal(pbe.OIDPBMAC1) {
			out.MAC = HMAC
			out.MACIterations = int(min(m.iterations, 1<<31-1))
			for _, h := range macHashes {
				if h.oid.Equal(m.algorithm.Algorithm) {
					out.MACHash = h.hash
				}
			}
		}
	}
	e, err := o.decode(limits, authSafe)
	if err != nil {
		return nil, err
	}
	safes, err := children(e, 0, limits.MaxSafes)
	if err != nil {
		return nil, err
	}
	for _, s := range safes {
		id, content, err := contentInfo(s)
		if err != nil {
			return nil, err
		}
		if id.Equal(oidEncryptedData) {
			alg, _, err := encryptedData(content)
			if err != nil {
				return nil, err
			}
			out.SafeAlgorithms = append(out.SafeAlgorithms, alg.Algorithm)
			continue
		}
		if !id.Equal(oidData) {
			continue
		}
		b, err := octets(content)
		if err != nil {
			return nil, err
		}
		sc, err := o.decode(limits, b)
		if err != nil {
			return nil, err
		}
		bags, err := children(sc, 0, limits.MaxBags)
		if err != nil {
			return nil, err
		}
		for _, bag := range bags {
			f, err := children(bag, 2, 3)
			if err != nil {
				return nil, err
			}
			if id, err := objectID(f[0]); err != nil || !id.Equal(oidShroudedKeyBag) {
				continue
			}
			v, err := explicit(f[1])
			if err != nil {
				return nil, err
			}
			k, err := children(v, 2, 2)
			if err != nil {
				return nil, err
			}
			alg, err := pkix.ParseAlgorithmIdentifier(k[0])
			if err != nil {
				return nil, malformed("key bag")
			}
			out.KeyAlgorithms = append(out.KeyAlgorithms, alg.Algorithm)
		}
	}
	return out, nil
}
