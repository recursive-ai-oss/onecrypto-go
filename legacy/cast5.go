package legacy

import (
	"encoding/binary"
	"math/bits"
)

// CAST5BlockSize is the block size of CAST5 in bytes.
const CAST5BlockSize = 8

// CAST5 is a CAST5 (CAST-128, RFC 2144) key expanded for decryption. It is safe
// for concurrent use.
//
// CAST5 is not constant time: it indexes its S-boxes with bytes derived from the
// key and the data, in the key schedule and in every round, as the algorithm
// defines. Code sharing the processor cache may learn something about both. Its
// 64-bit block also limits how much data one key can protect. Use it only to
// read data that already exists.
type CAST5 struct {
	km     [16]uint32 // masking subkeys
	kr     [16]uint8  // rotation subkeys
	rounds int
}

// String does not show the key, so that printing or logging does not leak it.
func (CAST5) String() string { return "legacy.CAST5" }

// GoString does the same for %#v.
func (v CAST5) GoString() string { return v.String() }

var _ Cipher = (*CAST5)(nil)

// NewCAST5 expands a key of 5 to 16 bytes (RFC 2144 2.5). Any other length is a
// [KeySizeError].
func NewCAST5(key []byte) (*CAST5, error) {
	if len(key) < 5 || len(key) > 16 {
		return nil, KeySizeError(len(key))
	}
	var x [16]byte
	copy(x[:], key)
	var k [32]uint32
	cast5Schedule(&k, &x)
	// Keys of 80 bits and less take 12 rounds. The length is public.
	c := &CAST5{rounds: 16}
	if len(key) <= 10 {
		c.rounds = 12
	}
	for i := range c.km {
		c.km[i], c.kr[i] = k[i], uint8(k[16+i]&31)
	}
	clear(x[:])
	clear(k[:])
	return c, nil
}

// getWord and putWord access the four bytes of a key schedule variable that start at i.
func getWord(v *[16]byte, i int) uint32    { return binary.BigEndian.Uint32(v[i:]) }
func putWord(v *[16]byte, i int, w uint32) { binary.BigEndian.PutUint32(v[i:], w) }

// f is the round function of round i, counted from 0 (RFC 2144 2.2).
func (c *CAST5) f(i int, d uint32) uint32 {
	km, kr := c.km[i], int(c.kr[i])
	var v uint32
	switch i % 3 {
	case 0:
		v = km + d
	case 1:
		v = km ^ d
	default:
		v = km - d
	}
	v = bits.RotateLeft32(v, kr)
	a, b, cc, dd := cast5S[0][v>>24], cast5S[1][v>>16&0xff], cast5S[2][v>>8&0xff], cast5S[3][v&0xff]
	switch i % 3 {
	case 0:
		return (a ^ b) - cc + dd
	case 1:
		return (a - b + cc) ^ dd
	}
	return ((a + b) ^ cc) - dd
}

// BlockSize returns [CAST5BlockSize].
func (c *CAST5) BlockSize() int { return CAST5BlockSize }

// Decrypt implements [Cipher].
func (c *CAST5) Decrypt(dst, src []byte) {
	_, _ = src[7], dst[7]
	l, r := binary.BigEndian.Uint32(src), binary.BigEndian.Uint32(src[4:])
	for i := c.rounds - 1; i >= 0; i-- {
		l, r = r, l^c.f(i, r)
	}
	binary.BigEndian.PutUint32(dst, r)
	binary.BigEndian.PutUint32(dst[4:], l)
}

func (c *CAST5) encrypt(dst, src []byte) {
	_, _ = src[7], dst[7]
	l, r := binary.BigEndian.Uint32(src), binary.BigEndian.Uint32(src[4:])
	for i := range c.rounds {
		l, r = r, l^c.f(i, r)
	}
	binary.BigEndian.PutUint32(dst, r)
	binary.BigEndian.PutUint32(dst[4:], l)
}
