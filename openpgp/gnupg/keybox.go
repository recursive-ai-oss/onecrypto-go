package gnupg

import (
	"bytes"
	"crypto/sha1"
	"encoding/binary"
	"io"
	"time"

	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

// BlobType says what a keybox blob holds.
type BlobType uint8

// The blob types. Blobs of other types, such as deleted ones, are carried
// through unread.
const (
	BlobHeader  BlobType = 1
	BlobOpenPGP BlobType = 2
	BlobX509    BlobType = 3
)

const (
	headerSize    = 32
	checksumSize  = sha1.Size
	flagOpenPGP   = 0x0002
	keyInfoSize1  = 28 // version 1: fingerprint, key ID offset, flags, reserved
	keyInfoSize2  = 56 // version 2: 32-octet fingerprint, flags, reserved, keygrip
	nameEntrySize = 12
)

const keyboxMagic = "KBXf"

// Keybox is a parsed keybox file (pubring.kbx).
type Keybox struct {
	// OpenPGP reports the header flag that says the file holds OpenPGP keys.
	OpenPGP bool
	// Blobs are those that follow the header, in file order.
	Blobs []*Blob

	header []byte
}

// Blob is one record of a keybox. The fields are read from the index the
// keybox keeps; for an OpenPGP blob, judge the certificates that [Blob.Certificates]
// returns and not the index.
type Blob struct {
	Type BlobType
	// Fingerprints are those of every key of the blob, the primary first.
	Fingerprints [][]byte
	// Names are the user IDs of an OpenPGP blob, or the issuer and subject
	// names of an X.509 one.
	Names []string
	// Data is the transferable key of an OpenPGP blob, or the DER
	// certificate of an X.509 one.
	Data []byte
	// ChecksumValid reports that the SHA-1 digest closing the blob matches
	// it. It guards against damage, not against an attacker.
	ChecksumValid bool

	raw []byte
}

// ParseKeybox reads a keybox file. The blobs alias data.
func ParseKeybox(data []byte, l Limits) (*Keybox, error) {
	l = l.withDefaults()
	var k Keybox
	for first := true; first || len(data) > 0; first = false {
		if len(data) < 5 {
			return nil, malformed("keybox: truncated")
		}
		n := binary.BigEndian.Uint32(data)
		if uint64(n) > uint64(l.MaxBlobSize) {
			return nil, limited("keybox blob size")
		}
		if n < 5 || uint64(n) > uint64(len(data)) {
			return nil, malformed("keybox: blob length")
		}
		raw := data[:n:n]
		data = data[n:]
		if first {
			if n < headerSize || BlobType(raw[4]) != BlobHeader || string(raw[8:12]) != keyboxMagic {
				return nil, malformed("keybox: no header")
			}
			if raw[5] != 1 {
				return nil, unsupported("this keybox version")
			}
			k.header = raw
			k.OpenPGP = binary.BigEndian.Uint16(raw[6:])&flagOpenPGP != 0
			continue
		}
		if len(k.Blobs)+1 >= l.MaxBlobs {
			return nil, limited("keybox blob count")
		}
		b := &Blob{Type: BlobType(raw[4]), raw: raw}
		if b.Type == BlobOpenPGP || b.Type == BlobX509 {
			if err := b.parse(l); err != nil {
				return nil, err
			}
		}
		k.Blobs = append(k.Blobs, b)
	}
	return &k, nil
}

// cursor reads the fields of a blob. A read past the end sets bad.
type cursor struct {
	b   []byte
	bad bool
}

func (c *cursor) bytes(n int) []byte {
	if n < 0 || n > len(c.b) {
		c.bad, c.b = true, nil
		return nil
	}
	v := c.b[:n]
	c.b = c.b[n:]
	return v
}

func (c *cursor) u16() int {
	if v := c.bytes(2); v != nil {
		return int(binary.BigEndian.Uint16(v))
	}
	return 0
}

func (b *Blob) parse(l Limits) error {
	bad := malformed("keybox blob")
	raw := b.raw
	if len(raw) < 20+checksumSize {
		return bad
	}
	version := raw[5]
	if version != 1 && version != 2 {
		return unsupported("this keybox blob version")
	}
	body := len(raw) - checksumSize
	sum := sha1.Sum(raw[:body])
	b.ChecksumValid = bytes.Equal(sum[:], raw[body:])

	offset, length := uint64(binary.BigEndian.Uint32(raw[8:])), uint64(binary.BigEndian.Uint32(raw[12:]))
	if offset < 20 || offset+length > uint64(body) {
		return malformed("keybox blob: data outside it")
	}
	b.Data = raw[offset : offset+length : offset+length]

	c := &cursor{b: raw[16:offset]}
	count, size := c.u16(), c.u16()
	min, fingerprint := keyInfoSize1, 20
	if version == 2 {
		min, fingerprint = keyInfoSize2, 32
	}
	if count == 0 || size < min || count > len(c.b)/size {
		return malformed("keybox blob: key table")
	}
	for range count {
		e := c.bytes(size)
		f := e[:fingerprint]
		// A version 4 fingerprint in a version 2 entry is padded with zeros.
		if version == 2 && binary.BigEndian.Uint16(e[32:])&0x0080 == 0 && allZero(f[20:]) {
			f = f[:20]
		}
		b.Fingerprints = append(b.Fingerprints, f)
	}
	c.bytes(c.u16()) // serial number
	count, size = c.u16(), c.u16()
	if c.bad || count > 0 && (size < nameEntrySize || count > len(c.b)/size) {
		return malformed("keybox blob: names")
	}
	// Names may overlap, so their total is bounded as well as each one.
	total := 0
	for range count {
		e := c.bytes(size)
		at, n := uint64(binary.BigEndian.Uint32(e)), uint64(binary.BigEndian.Uint32(e[4:]))
		if at+n > uint64(body) {
			return malformed("keybox blob: name outside it")
		}
		if total += int(n); total > 4*len(raw) {
			return limited("keybox name size")
		}
		b.Names = append(b.Names, string(raw[at:at+n]))
	}
	if c.bad {
		return bad
	}
	if b.Type == BlobOpenPGP {
		if _, err := openpgp.ParseCertificates(b.Data, l.OpenPGP); err != nil {
			return err
		}
	}
	return nil
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// Certificates returns the certificates of an OpenPGP blob.
func (b *Blob) Certificates(l Limits) (openpgp.Keyring, error) {
	if b.Type != BlobOpenPGP {
		return nil, unsupported("certificates of a blob that is not OpenPGP")
	}
	return openpgp.ParseCertificates(b.Data, l.withDefaults().OpenPGP)
}

// Certificates returns the certificates of every OpenPGP blob, in file order.
// Certificates of one primary key in several blobs are returned as one, at the
// place of the first, as [openpgp.ReadCertificates] reads them from one file.
func (k *Keybox) Certificates(l Limits) (openpgp.Keyring, error) {
	var out openpgp.Keyring
	for _, b := range k.Blobs {
		if b.Type != BlobOpenPGP {
			continue
		}
		c, err := b.Certificates(l)
		if err != nil {
			return nil, err
		}
		out = append(out, c...)
	}
	return joinCopies(out)
}

// joinCopies reads the certificates that share a primary key again, together.
func joinCopies(ring openpgp.Keyring) (openpgp.Keyring, error) {
	if len(ring) < 2 {
		return ring, nil
	}
	at := make(map[string][]*openpgp.Certificate, len(ring))
	for _, c := range ring {
		fp := string(c.Fingerprint())
		at[fp] = append(at[fp], c)
	}
	if len(at) == len(ring) {
		return ring, nil
	}
	var out openpgp.Keyring
	for _, c := range ring {
		fp := string(c.Fingerprint())
		copies := at[fp]
		if copies == nil {
			continue // joined at an earlier one
		}
		delete(at, fp)
		if len(copies) > 1 {
			var b bytes.Buffer
			for _, one := range copies {
				if _, err := one.WriteSecretTo(&b); err != nil {
					return nil, err
				}
			}
			// What was read once is not held to the reading limits again.
			joined, err := openpgp.ParseCertificates(b.Bytes(), policy.Limits{MaxContentSize: int64(b.Len()),
				MaxPacketSize: b.Len(), MaxPackets: 1 << 30, MaxMPIBits: 1 << 16, MaxSubpackets: 1 << 20})
			if err != nil {
				return nil, err
			}
			c = joined[0]
		}
		out = append(out, c)
	}
	return out, nil
}

// WriteTo writes the keybox. A parsed one that was not changed is written back
// byte for byte. Blobs are written as they were read: [Keybox.Add] writes no
// secret key data, but whatever a parsed file held is written again.
func (k *Keybox) WriteTo(w io.Writer) (int64, error) {
	b := append([]byte(nil), k.header...)
	if k.header == nil {
		b = newHeader(time.Now())
	}
	for _, blob := range k.Blobs {
		b = append(b, blob.raw...)
	}
	n, err := w.Write(b)
	return int64(n), err
}

// NewKeybox returns an empty keybox for OpenPGP keys, made at the instant
// created.
func NewKeybox(created time.Time) *Keybox {
	return &Keybox{OpenPGP: true, header: newHeader(created)}
}

func newHeader(created time.Time) []byte {
	b := binary.BigEndian.AppendUint32(nil, headerSize)
	b = append(b, byte(BlobHeader), 1, 0, flagOpenPGP)
	b = append(b, keyboxMagic...)
	b = append(b, 0, 0, 0, 0)
	b = binary.BigEndian.AppendUint32(b, uint32(created.Unix()))
	b = binary.BigEndian.AppendUint32(b, uint32(created.Unix()))
	return append(b, make([]byte, headerSize-len(b))...)
}

// Add appends a blob for the public part of the certificate; secret key data is
// never written. Only certificates with version 4 keys can be added. The keybox
// is not checked for a blob that already holds the certificate. Signatures
// marked as not to be exported are left out: see [openpgp.Certificate.WithoutSecrets].
func (k *Keybox) Add(c *openpgp.Certificate) error {
	return k.add(c, (*openpgp.Certificate).WithoutSecrets)
}

// AddWithLocal is [Keybox.Add] keeping the signatures marked as not to be
// exported, such as local certifications, as GnuPG does in its own keybox.
func (k *Keybox) AddWithLocal(c *openpgp.Certificate) error {
	return k.add(c, (*openpgp.Certificate).WithoutSecretsWithLocal)
}

func (k *Keybox) add(c *openpgp.Certificate, part func(*openpgp.Certificate) (*openpgp.Certificate, error)) error {
	public, err := part(c)
	if err != nil {
		return err
	}
	for _, key := range public.Keys() {
		if key.Version() != 4 {
			return unsupported("adding keys other than version 4 to a keybox")
		}
	}
	var data bytes.Buffer
	if _, err := public.WriteWithLocalTo(&data); err != nil {
		return err
	}
	raw, err := newBlob(public, data.Bytes(), time.Now())
	if err != nil {
		return err
	}
	l := Limits{}.withDefaults()
	b := &Blob{Type: BlobOpenPGP, raw: raw}
	if len(raw) > l.MaxBlobSize {
		return limited("keybox blob size")
	}
	if err := b.parse(l); err != nil {
		return err
	}
	k.Blobs = append(k.Blobs, b)
	return nil
}

func newBlob(c *openpgp.Certificate, data []byte, now time.Time) ([]byte, error) {
	keys := c.Keys()
	var ids []string
	signatures := len(c.Primary.Signatures)
	for _, key := range c.Subkeys {
		signatures += len(key.Signatures)
	}
	for _, u := range c.UserIDs {
		if u.Attribute == nil {
			ids = append(ids, u.ID)
		}
		signatures += len(u.Signatures)
	}
	if len(keys) > 0xffff || len(ids) > 0xffff || signatures > 0xffff {
		return nil, limited("keybox blob")
	}
	be := binary.BigEndian
	b := make([]byte, 16) // length, type, version, flags, data offset and length
	b = be.AppendUint16(b, uint16(len(keys)))
	b = be.AppendUint16(b, keyInfoSize1)
	for _, key := range keys {
		// The key ID is the end of the fingerprint: its offset is that far in.
		at := len(b) + 12
		b = append(b, key.Fingerprint()...)
		b = be.AppendUint32(b, uint32(at))
		b = append(b, 0, 0, 0, 0)
	}
	b = be.AppendUint16(b, 0) // no serial number
	b = be.AppendUint16(b, uint16(len(ids)))
	b = be.AppendUint16(b, nameEntrySize)
	names := len(b)
	b = append(b, make([]byte, nameEntrySize*len(ids))...)
	b = be.AppendUint16(b, uint16(signatures))
	b = be.AppendUint16(b, 4)
	b = append(b, make([]byte, 4*signatures)...)
	b = append(b, make([]byte, 12)...) // owner trust, validity, recheck, latest
	b = be.AppendUint32(b, uint32(now.Unix()))
	b = be.AppendUint32(b, 0) // no reserved space

	offset := len(b)
	// The names point into the key block.
	packets, err := packet.Parse(data, Limits{}.withDefaults().OpenPGP)
	if err != nil {
		return nil, err
	}
	i, end := 0, 0
	for _, f := range packets {
		u, ok := f.Packet.(*packet.UserID)
		if !ok || i >= len(ids) {
			continue
		}
		at := bytes.Index(data[end:], u.ID)
		if at < 0 {
			return nil, malformed("keybox blob: user ID")
		}
		at += end
		end = at + len(u.ID)
		e := b[names+nameEntrySize*i:]
		be.PutUint32(e, uint32(offset+at))
		be.PutUint32(e[4:], uint32(len(u.ID)))
		i++
	}
	b = append(b, data...)
	be.PutUint32(b, uint32(len(b)+checksumSize))
	b[4], b[5] = byte(BlobOpenPGP), 1
	be.PutUint32(b[8:], uint32(offset))
	be.PutUint32(b[12:], uint32(len(data)))
	sum := sha1.Sum(b)
	return append(b, sum[:]...), nil
}
