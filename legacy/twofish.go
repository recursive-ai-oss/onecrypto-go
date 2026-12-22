package legacy

import (
	"encoding/binary"
	"math/bits"
)

// TwofishBlockSize is the block size of Twofish in bytes.
const TwofishBlockSize = 16

// Twofish is a Twofish key expanded for decryption (B. Schneier, J. Kelsey, D.
// Whiting, D. Wagner, C. Hall and N. Ferguson, "Twofish: A 128-Bit Block
// Cipher", 1998). It is safe for concurrent use.
//
// The key-dependent S-boxes are computed for every byte, from 4-bit tables held
// in machine words, so no branch or memory index depends on the key or the data.
// That is slower than the usual precomputed tables. Use it only to read data
// that already exists.
type Twofish struct {
	k [40]uint32 // whitening and round subkeys
	s []uint32   // the S-box key words, in the order h takes them
}

// String does not show the key, so that printing or logging does not leak it.
func (Twofish) String() string { return "legacy.Twofish" }

// GoString does the same for %#v.
func (v Twofish) GoString() string { return v.String() }

var _ Cipher = (*Twofish)(nil)

// NewTwofish expands a key of 16, 24 or 32 bytes. Any other length is a
// [KeySizeError].
func NewTwofish(key []byte) (*Twofish, error) {
	switch len(key) {
	case 16, 24, 32:
	default:
		return nil, KeySizeError(len(key))
	}
	n := len(key) / 8
	c := &Twofish{s: make([]uint32, n)}
	var even, odd [4]uint32
	for i := range n {
		even[i] = binary.LittleEndian.Uint32(key[8*i:])
		odd[i] = binary.LittleEndian.Uint32(key[8*i+4:])
		c.s[n-1-i] = twofishRS(binary.LittleEndian.Uint64(key[8*i:]))
	}
	for i := uint32(0); i < 20; i++ {
		a := twofishH(2*i*0x01010101, even[:n])
		b := bits.RotateLeft32(twofishH((2*i+1)*0x01010101, odd[:n]), 8)
		c.k[2*i] = a + b
		c.k[2*i+1] = bits.RotateLeft32(a+2*b, 9)
	}
	clear(even[:])
	clear(odd[:])
	return c, nil
}

// The 4-bit tables t0 to t3 of the permutations q0 and q1 (section 4.3.5),
// entry i in the i-th nibble from the bottom.
const (
	q0t0 = 0x4ace95b023f6d718
	q0t1 = 0xd9076a4f53218bce
	q0t2 = 0x17423f8c09d6e5ab
	q0t3 = 0xac5803b9e6214f7d
	q1t0 = 0x5ca04913e67fdb82
	q1t1 = 0x809f5ad673c4b2e1
	q1t2 = 0xf3b28de0a96157c4
	q1t3 = 0xa802f746ed3c159b
)

// q is the construction of q0 and q1 from their four tables.
func q(x uint8, t0, t1, t2, t3 uint64) uint8 {
	look := func(t uint64, i uint8) uint8 { return uint8(t>>(4*i)) & 15 }
	mix := func(a, b uint8) (uint8, uint8) { return a ^ b, a ^ (b>>1|b<<3)&15 ^ (a<<3)&15 }
	a, b := mix(x>>4, x&15)
	a, b = mix(look(t0, a), look(t1, b))
	return look(t3, b)<<4 | look(t2, a)
}

func q0(x uint8) uint8 { return q(x, q0t0, q0t1, q0t2, q0t3) }
func q1(x uint8) uint8 { return q(x, q1t0, q1t1, q1t2, q1t3) }

// twofishRS multiplies eight key bytes by the RS matrix over GF(2^8) with the
// polynomial x^8+x^6+x^3+x^2+1 (section 4.3).
func twofishRS(m uint64) (s uint32) {
	matrix := [4][8]uint8{
		{0x01, 0xa4, 0x55, 0x87, 0x5a, 0x58, 0xdb, 0x9e},
		{0xa4, 0x56, 0x82, 0xf3, 0x1e, 0xc6, 0x68, 0xe5},
		{0x02, 0xa1, 0xfc, 0xc1, 0x47, 0xae, 0x3d, 0x19},
		{0xa4, 0x55, 0x87, 0x5a, 0x58, 0xdb, 0x9e, 0x03},
	}
	for row, coefficients := range matrix {
		var sum uint8
		for col, c := range coefficients {
			v := uint8(m >> (8 * col))
			// The coefficients are public, the bytes of the key are not.
			for ; c != 0; c >>= 1 {
				sum ^= v & -(c & 1)
				v = v<<1 ^ 0x4d&-(v>>7)
			}
		}
		s |= uint32(sum) << (8 * row)
	}
	return s
}

// twofishMDS multiplies the four bytes of y by the MDS matrix over GF(2^8) with
// the polynomial x^8+x^6+x^5+x^3+1 (section 4.2). Its entries are 01, 5B and
// EF, computed here for all four bytes at once.
func twofishMDS(y uint32) uint32 {
	var p [8]uint32 // y times x^i, byte by byte
	p[0] = y
	for i := 1; i < 8; i++ {
		v := p[i-1]
		p[i] = v<<1&0xfefefefe ^ (v>>7&0x01010101)*0x69
	}
	x5b := p[0] ^ p[1] ^ p[3] ^ p[4] ^ p[6]
	xef := x5b ^ p[2] ^ p[4] ^ p[5] ^ p[7]

	b := func(v uint32, i int) uint32 { return v >> (8 * i) & 0xff }
	z0 := b(y, 0) ^ b(xef, 1) ^ b(x5b, 2) ^ b(x5b, 3)
	z1 := b(x5b, 0) ^ b(xef, 1) ^ b(xef, 2) ^ b(y, 3)
	z2 := b(xef, 0) ^ b(x5b, 1) ^ b(y, 2) ^ b(xef, 3)
	z3 := b(xef, 0) ^ b(y, 1) ^ b(xef, 2) ^ b(x5b, 3)
	return z0 | z1<<8 | z2<<16 | z3<<24
}

// twofishH is the function h of section 4.3.2, for a list of 2, 3 or 4 words.
func twofishH(x uint32, l []uint32) uint32 {
	y0, y1, y2, y3 := uint8(x), uint8(x>>8), uint8(x>>16), uint8(x>>24)
	xor := func(w uint32) {
		y0, y1, y2, y3 = y0^uint8(w), y1^uint8(w>>8), y2^uint8(w>>16), y3^uint8(w>>24)
	}
	if len(l) == 4 {
		y0, y1, y2, y3 = q1(y0), q0(y1), q0(y2), q1(y3)
		xor(l[3])
	}
	if len(l) >= 3 {
		y0, y1, y2, y3 = q1(y0), q1(y1), q0(y2), q0(y3)
		xor(l[2])
	}
	y0, y1, y2, y3 = q0(y0), q1(y1), q0(y2), q1(y3)
	xor(l[1])
	y0, y1, y2, y3 = q0(y0), q0(y1), q1(y2), q1(y3)
	xor(l[0])
	y0, y1, y2, y3 = q1(y0), q0(y1), q1(y2), q0(y3)
	return twofishMDS(uint32(y0) | uint32(y1)<<8 | uint32(y2)<<16 | uint32(y3)<<24)
}

// round returns the two words round r adds into the other half.
func (c *Twofish) round(r int, r0, r1 uint32) (f0, f1 uint32) {
	t0 := twofishH(r0, c.s)
	t1 := twofishH(bits.RotateLeft32(r1, 8), c.s)
	return t0 + t1 + c.k[2*r+8], t0 + 2*t1 + c.k[2*r+9]
}

// BlockSize returns [TwofishBlockSize].
func (c *Twofish) BlockSize() int { return TwofishBlockSize }

// Decrypt implements [Cipher].
func (c *Twofish) Decrypt(dst, src []byte) {
	_, _ = src[15], dst[15]
	word := func(i int) uint32 { return binary.LittleEndian.Uint32(src[4*i:]) ^ c.k[4+i] }
	// The output of the last round, whose swap encryption undoes.
	r2, r3, r0, r1 := word(0), word(1), word(2), word(3)
	for r := 15; r >= 0; r-- {
		p0, p1 := r2, r3 // the half the round left unchanged
		f0, f1 := c.round(r, p0, p1)
		r2 = bits.RotateLeft32(r0, 1) ^ f0
		r3 = bits.RotateLeft32(r1^f1, -1)
		r0, r1 = p0, p1
	}
	for i, w := range [4]uint32{r0, r1, r2, r3} {
		binary.LittleEndian.PutUint32(dst[4*i:], w^c.k[i])
	}
}

func (c *Twofish) encrypt(dst, src []byte) {
	_, _ = src[15], dst[15]
	word := func(i int) uint32 { return binary.LittleEndian.Uint32(src[4*i:]) ^ c.k[i] }
	r0, r1, r2, r3 := word(0), word(1), word(2), word(3)
	for r := range 16 {
		f0, f1 := c.round(r, r0, r1)
		r2 = bits.RotateLeft32(r2^f0, -1)
		r3 = bits.RotateLeft32(r3, 1) ^ f1
		r0, r1, r2, r3 = r2, r3, r0, r1
	}
	for i, w := range [4]uint32{r2, r3, r0, r1} {
		binary.LittleEndian.PutUint32(dst[4*i:], w^c.k[4+i])
	}
}
