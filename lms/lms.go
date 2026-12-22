// Package lms implements the stateful hash-based signatures LMS and HSS of RFC
// 8554, with the parameter sets of NIST SP 800-208.
//
// Verification is like any other signature scheme. Signing is not: a key holds
// a fixed number of one-time leaves, and using one leaf twice lets an attacker
// forge signatures. A private key therefore signs only through a [Store] that
// durably records each leaf before the signature exists. Read the docs of
// [Store] and [PrivateKey] before using one.
//
// LMS is a single tree; HSS stacks up to 8 of them to get more signatures.
package lms

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/binary"
	"strconv"

	"recursiveai.org/go/onecrypto/internal/errs"
)

// MaxLevels is the largest number of trees in an HSS key.
const MaxLevels = 8

// Params is the shape of one tree. Type and OTS must use the same hash function
// and size (SP 800-208 section 4).
type Params struct {
	Type Type
	OTS  OTSType
}

// shape is what a Params stands for.
type shape struct {
	shake    bool
	n, h     int // node size and tree height
	w, p, ls int // LM-OTS width, chain count and checksum shift
	lms      Type
	ots      OTSType
}

func shapeOf(t Type, o OTSType) (shape, error) {
	if t < SHA256_M32_H5 || t > SHAKE_M24_H25 || o < SHA256_N32_W1 || o > SHAKE_N24_W8 {
		return shape{}, errs.New(errs.ErrUnsupported, "lms: unknown parameter set")
	}
	family := int(t-SHA256_M32_H5) / 5
	if family != int(o-SHA256_N32_W1)/4 {
		return shape{}, errs.New(errs.ErrUnsupported, "lms: the LMS and LM-OTS hashes differ")
	}
	s := shape{shake: family >= 2, n: 32, h: (int(t-SHA256_M32_H5)%5 + 1) * 5, lms: t, ots: o}
	if family%2 == 1 {
		s.n = 24
	}
	s.w = 1 << (int(o-SHA256_N32_W1) % 4)
	// RFC 8554 appendix B.
	u := 8 * s.n / s.w
	bitsOfSum := 0
	for sum := (1<<s.w - 1) * u; sum > 0; sum >>= 1 {
		bitsOfSum++
	}
	v := (bitsOfSum + s.w - 1) / s.w
	s.p, s.ls = u+v, 16-v*s.w
	return s, nil
}

func (s *shape) otsSigSize() int { return 4 + s.n*(1+s.p) }
func (s *shape) sigSize() int    { return 4 + s.otsSigSize() + 4 + s.h*s.n }
func (s *shape) publicSize() int { return 4 + 4 + 16 + s.n }

// hash writes SHA-256 or SHAKE256 of data, cut to n bytes, to out, which may
// overlap data.
func (s *shape) hash(out, data []byte) {
	if s.shake {
		copy(out, sha3.SumSHAKE256(data, s.n))
		return
	}
	sum := sha256.Sum256(data)
	copy(out, sum[:s.n])
}

func (s *shape) sum(parts ...[]byte) []byte {
	var data []byte
	for _, p := range parts {
		data = append(data, p...)
	}
	out := make([]byte, s.n)
	s.hash(out, data)
	return out
}

// The domain separators of RFC 8554.
var (
	dPublic  = []byte{0x80, 0x80}
	dMessage = []byte{0x81, 0x81}
	dLeaf    = []byte{0x82, 0x82}
	dNode    = []byte{0x83, 0x83}
)

func u32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }

// chain advances x, chain number i of the one-time key (id, q), from step
// start to step stop.
func (s *shape) chain(x, id []byte, q uint32, i, start, stop int) {
	var buf [16 + 4 + 2 + 1 + 32]byte
	copy(buf[:], id)
	binary.BigEndian.PutUint32(buf[16:], q)
	binary.BigEndian.PutUint16(buf[20:], uint16(i))
	data := buf[:23+s.n]
	for j := start; j < stop; j++ {
		data[22] = byte(j)
		copy(data[23:], x)
		s.hash(x, data)
	}
}

// digits returns the p Winternitz digits of the message hash and its checksum
// (RFC 8554 section 4.4).
func (s *shape) digits(q []byte) []int {
	coef := func(b []byte, i int) int {
		return int(b[i*s.w/8]) >> (8 - (s.w*(i%(8/s.w)) + s.w)) & (1<<s.w - 1)
	}
	sum := 0
	for i := range 8 * s.n / s.w {
		sum += 1<<s.w - 1 - coef(q, i)
	}
	b := binary.BigEndian.AppendUint16(bytes.Clone(q), uint16(sum<<s.ls))
	d := make([]int, s.p)
	for i := range d {
		d[i] = coef(b, i)
	}
	return d
}

func (s *shape) leafNode(id []byte, q uint32, otsPublic []byte) []byte {
	return s.sum(id, u32(1<<s.h+q), dLeaf, otsPublic)
}

// verify checks one LMS signature at the start of sig against the public key
// pub, which must be exactly one key. It returns the rest of sig.
func verify(pub, message, sig []byte) (rest []byte, err error) {
	s, err := parsePublic(pub)
	if err != nil {
		return nil, err
	}
	id, root := pub[8:24], pub[24:]
	invalid := errs.New(errs.ErrTampered, "lms: signature does not verify")
	// The signature's own type codes must be the key's.
	if len(sig) < s.sigSize() ||
		OTSType(binary.BigEndian.Uint32(sig[4:])) != s.ots ||
		Type(binary.BigEndian.Uint32(sig[4+s.otsSigSize():])) != s.lms {
		return nil, invalid
	}
	q := binary.BigEndian.Uint32(sig)
	if q >= 1<<s.h {
		return nil, invalid
	}
	c, y := sig[8:8+s.n], sig[8+s.n:4+s.otsSigSize()]
	path := sig[4+s.otsSigSize()+4 : s.sigSize()]

	digits := s.digits(s.sum(id, u32(q), dMessage, c, message))
	ends := append(append(append([]byte{}, id...), u32(q)...), dPublic...)
	x := make([]byte, s.n)
	for i, a := range digits {
		copy(x, y[i*s.n:])
		s.chain(x, id, q, i, a, 1<<s.w-1)
		ends = append(ends, x...)
	}
	node := s.leafNode(id, q, s.sum(ends))
	for r := 1<<s.h + q; r > 1; r >>= 1 {
		left, right := node, path[:s.n]
		if r&1 == 1 {
			left, right = right, left
		}
		node = s.sum(id, u32(r/2), dNode, left, right)
		path = path[s.n:]
	}
	if !bytes.Equal(node, root) {
		return nil, invalid
	}
	return sig[s.sigSize():], nil
}

// parsePublic checks the form of an LMS public key.
func parsePublic(pub []byte) (shape, error) {
	if len(pub) < 8 {
		return shape{}, errs.New(errs.ErrFormat, "lms: public key too short")
	}
	s, err := shapeOf(Type(binary.BigEndian.Uint32(pub)), OTSType(binary.BigEndian.Uint32(pub[4:])))
	if err != nil {
		return s, errs.New(errs.ErrFormat, "lms: the public key names no known parameter set")
	}
	if len(pub) != s.publicSize() {
		return s, errs.New(errs.ErrFormat, "lms: wrong public key length")
	}
	return s, nil
}

// PublicKey is an encoded LMS public key (RFC 8554 section 5.3).
type PublicKey []byte

// Equal reports whether pub and x are the same key.
func (pub PublicKey) Equal(x crypto.PublicKey) bool {
	o, ok := x.(PublicKey)
	return ok && bytes.Equal(pub, o)
}

// HSSPublicKey is an encoded HSS public key (RFC 8554 section 6.1).
type HSSPublicKey []byte

// Equal reports whether pub and x are the same key.
func (pub HSSPublicKey) Equal(x crypto.PublicKey) bool {
	o, ok := x.(HSSPublicKey)
	return ok && bytes.Equal(pub, o)
}

// Verify checks an LMS signature of message. A public key that is malformed or
// names no known parameter set gives onecrypto.ErrFormat; a signature that does not
// match, whatever is wrong with it, gives onecrypto.ErrTampered. The type does
// not tell whether a signer kept its state properly.
func Verify(pub PublicKey, message, signature []byte) error {
	rest, err := verify(pub, message, signature)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return errs.New(errs.ErrTampered, "lms: data after the signature")
	}
	return nil
}

// VerifyHSS checks an HSS signature of message, with errors as for [Verify].
func VerifyHSS(pub HSSPublicKey, message, signature []byte) error {
	if len(pub) < 4 {
		return errs.New(errs.ErrFormat, "lms: public key too short")
	}
	levels := binary.BigEndian.Uint32(pub)
	if levels < 1 || levels > MaxLevels {
		return errs.New(errs.ErrFormat, "lms: "+strconv.FormatUint(uint64(levels), 10)+" HSS levels")
	}
	key := []byte(pub[4:])
	if _, err := parsePublic(key); err != nil {
		return err
	}
	invalid := errs.New(errs.ErrTampered, "lms: signature does not verify")
	if len(signature) < 4 || binary.BigEndian.Uint32(signature) != levels-1 {
		return invalid
	}
	sig := signature[4:]
	// Each level signs the public key of the one below it.
	for range levels - 1 {
		if len(sig) < 8 {
			return invalid
		}
		// The signature's length follows from its own type codes, which verify
		// compares with the signing key's.
		s, err := parsePublic(key)
		if err != nil {
			return invalid
		}
		if len(sig) < s.sigSize()+8 {
			return invalid
		}
		child := sig[s.sigSize():]
		cs, err := shapeOf(Type(binary.BigEndian.Uint32(child)), OTSType(binary.BigEndian.Uint32(child[4:])))
		if err != nil || len(child) < cs.publicSize() {
			return invalid
		}
		next := child[:cs.publicSize()]
		if _, err := verify(key, next, sig[:s.sigSize()]); err != nil {
			return invalid
		}
		key, sig = next, child[cs.publicSize():]
	}
	rest, err := verify(key, message, sig)
	if err != nil || len(rest) != 0 {
		return invalid
	}
	return nil
}
