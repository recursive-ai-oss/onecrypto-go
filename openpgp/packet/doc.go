// Package packet is the packet layer of OpenPGP (RFC 9580, with version 3
// keys and signatures from RFC 4880 and the version 5 forms of LibrePGP as
// read): every packet type, read and written without loss, and ASCII armor.
//
// [Parse] works on data held in memory and returns each packet with the way it
// was framed, so that [Append] reproduces the input byte for byte. [Reader]
// streams: it hands out each packet body as an io.Reader, whatever its length
// encoding, in constant memory.
//
// Nothing here checks a signature or decrypts: package openpgp does.
package packet

import (
	"math/bits"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/policy"
)

// Tag is the packet type identifier (RFC 9580 5).
type Tag uint8

// The packet types. Tags 40 to 63 are non-critical: a reader that does not
// know one skips it.
const (
	TagPublicKeySessionKey    Tag = 1
	TagSignature              Tag = 2
	TagSymmetricKeySessionKey Tag = 3
	TagOnePassSignature       Tag = 4
	TagSecretKey              Tag = 5
	TagPublicKey              Tag = 6
	TagSecretSubkey           Tag = 7
	TagCompressedData         Tag = 8
	TagSymmetricallyEncrypted Tag = 9
	TagMarker                 Tag = 10
	TagLiteralData            Tag = 11
	TagTrust                  Tag = 12
	TagUserID                 Tag = 13
	TagPublicSubkey           Tag = 14
	TagUserAttribute          Tag = 17
	TagIntegrityProtected     Tag = 18
	TagModificationDetection  Tag = 19
	TagAEADEncrypted          Tag = 20 // LibrePGP
	TagPadding                Tag = 21
)

// Critical reports whether a reader that does not know the tag must refuse the
// whole sequence (RFC 9580 4.3).
func (t Tag) Critical() bool { return t < 40 }

// isData reports whether the packet carries message content, which may be
// large and may be framed with partial or indeterminate lengths (RFC 9580
// 4.2.1.4).
func (t Tag) isData() bool {
	switch t {
	case TagCompressedData, TagSymmetricallyEncrypted, TagLiteralData, TagIntegrityProtected, TagAEADEncrypted:
		return true
	}
	return false
}

// Packet is the decoded content of one packet. Parsed packets must not be
// changed: a signature is verified over the bytes it was read from.
type Packet interface {
	// Tag returns the packet type.
	Tag() Tag
	// AppendBody appends the packet body, without its header, to dst.
	AppendBody(dst []byte) ([]byte, error)
}

// Unknown is a packet whose type or version this package does not decode. It
// is kept as read.
type Unknown struct {
	Type Tag
	Body []byte
}

// Tag returns the packet type.
func (u *Unknown) Tag() Tag { return u.Type }

// AppendBody appends the body as read.
func (u *Unknown) AppendBody(dst []byte) ([]byte, error) { return append(dst, u.Body...), nil }

func malformed(what string) error { return errs.New(errs.ErrFormat, "openpgp: malformed "+what) }

func limited(what string) error { return errs.New(errs.ErrLimit, "openpgp: "+what+" limit exceeded") }

// limits returns the limits with their defaults.
func limits(l policy.Limits) policy.Limits { return l.WithDefaults() }

// reader is a cursor over a packet body. The first short read sets bad, after
// which every read returns zeros.
type cursor struct {
	b   []byte
	bad bool
}

func (c *cursor) take(n int) []byte {
	if c.bad || n < 0 || n > len(c.b) {
		c.bad = true
		c.b = nil
		return nil
	}
	v := c.b[:n:n]
	c.b = c.b[n:]
	return v
}

func (c *cursor) byte() byte {
	v := c.take(1)
	if v == nil {
		return 0
	}
	return v[0]
}

func (c *cursor) uint16() uint16 {
	v := c.take(2)
	if v == nil {
		return 0
	}
	return uint16(v[0])<<8 | uint16(v[1])
}

func (c *cursor) uint32() uint32 {
	v := c.take(4)
	if v == nil {
		return 0
	}
	return uint32(v[0])<<24 | uint32(v[1])<<16 | uint32(v[2])<<8 | uint32(v[3])
}

func (c *cursor) rest() []byte { return c.take(len(c.b)) }

// MPI is a multiprecision integer as encoded (RFC 9580 3.2): the declared
// bit count and the octets, big-endian.
type MPI struct {
	Bits  uint16
	Bytes []byte
}

// ParseMPIs reads n multiprecision integers from the start of b and returns
// them with what follows. The zero Limits means the defaults. The integers
// alias b.
func ParseMPIs(b []byte, n int, l policy.Limits) (mpis []MPI, rest []byte, err error) {
	c := &cursor{b: b}
	if err := c.mpis(n, limits(l), &mpis); err != nil {
		return nil, nil, err
	}
	return mpis, c.b, nil
}

// NewMPI returns b, big-endian, as a multiprecision integer without leading
// zero bits. The integer aliases b, which may not exceed 8191 octets.
func NewMPI(b []byte) MPI {
	for len(b) > 0 && b[0] == 0 {
		b = b[1:]
	}
	if len(b) == 0 {
		return MPI{Bytes: b}
	}
	return MPI{Bits: uint16(8*(len(b)-1) + bits.Len8(b[0])), Bytes: b}
}

func (c *cursor) mpis(n int, l policy.Limits, out *[]MPI) error {
	for range n {
		bits := c.uint16()
		if int(bits) > l.MaxMPIBits {
			return limited("integer size")
		}
		m := MPI{Bits: bits, Bytes: c.take((int(bits) + 7) / 8)}
		if c.bad {
			return malformed("integer")
		}
		*out = append(*out, m)
	}
	return nil
}

func appendMPIs(dst []byte, m []MPI) ([]byte, error) {
	for _, v := range m {
		if len(v.Bytes) != (int(v.Bits)+7)/8 {
			return nil, malformed("integer: length does not match bit count")
		}
		dst = append(append(dst, byte(v.Bits>>8), byte(v.Bits)), v.Bytes...)
	}
	return dst, nil
}

func be16(dst []byte, v uint16) []byte { return append(dst, byte(v>>8), byte(v)) }

func be32(dst []byte, v uint32) []byte {
	return append(dst, byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}
