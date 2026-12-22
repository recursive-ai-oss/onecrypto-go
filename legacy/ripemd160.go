package legacy

import (
	"encoding/binary"
	"hash"
	"math/bits"
)

// RIPEMD160Size is the length of a RIPEMD-160 digest in bytes.
const RIPEMD160Size = 20

const ripemd160BlockSize = 64

// NewRIPEMD160 returns the RIPEMD-160 hash (H. Dobbertin, A. Bosselaers and B.
// Preneel, "RIPEMD-160: A Strengthened Version of RIPEMD", 1996), to check old
// signatures and to read keys and messages that derive keys with it. Do not use
// it for new data.
func NewRIPEMD160() hash.Hash {
	d := new(ripemd160)
	d.Reset()
	return d
}

type ripemd160 struct {
	h      [5]uint32
	block  [ripemd160BlockSize]byte
	n      int    // bytes waiting in block
	length uint64 // bytes written
}

func (d *ripemd160) Reset() {
	*d = ripemd160{h: [5]uint32{0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0}}
}

func (d *ripemd160) Size() int      { return RIPEMD160Size }
func (d *ripemd160) BlockSize() int { return ripemd160BlockSize }

func (d *ripemd160) Write(p []byte) (int, error) {
	written := len(p)
	d.length += uint64(written)
	if d.n > 0 {
		c := copy(d.block[d.n:], p)
		d.n += c
		p = p[c:]
		if d.n < ripemd160BlockSize {
			return written, nil
		}
		d.compress(d.block[:])
		d.n = 0
	}
	for ; len(p) >= ripemd160BlockSize; p = p[ripemd160BlockSize:] {
		d.compress(p)
	}
	d.n = copy(d.block[:], p)
	return written, nil
}

func (d *ripemd160) Sum(in []byte) []byte {
	c := *d // padding must not disturb the running hash
	var pad [ripemd160BlockSize + 8]byte
	pad[0] = 0x80
	n := 1 + (ripemd160BlockSize+55-c.n)%ripemd160BlockSize
	binary.LittleEndian.PutUint64(pad[n:], c.length<<3)
	c.Write(pad[:n+8])
	for _, v := range c.h {
		in = binary.LittleEndian.AppendUint32(in, v)
	}
	return in
}

// The message word and the rotation of each of the 80 steps of the left and the
// right line, and the constant of each round of 16.
var (
	ripemdR = [80]uint8{
		0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
		7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
		3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
		1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
		4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
	}
	ripemdRR = [80]uint8{
		5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
		6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
		15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
		8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
		12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
	}
	ripemdS = [80]uint8{
		11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
		7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
		11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
		11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
		9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
	}
	ripemdSS = [80]uint8{
		8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
		9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
		9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
		15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
		8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
	}
	ripemdK  = [5]uint32{0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e}
	ripemdKK = [5]uint32{0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000}
)

// ripemdF is the boolean function of round 0 to 4.
func ripemdF(round int, x, y, z uint32) uint32 {
	switch round {
	case 0:
		return x ^ y ^ z
	case 1:
		return x&y | ^x&z
	case 2:
		return (x | ^y) ^ z
	case 3:
		return x&z | y&^z
	}
	return x ^ (y | ^z)
}

func (d *ripemd160) compress(p []byte) {
	var x [16]uint32
	for i := range x {
		x[i] = binary.LittleEndian.Uint32(p[4*i:])
	}
	a, b, c, dd, e := d.h[0], d.h[1], d.h[2], d.h[3], d.h[4]
	aa, bb, cc, ddd, ee := a, b, c, dd, e
	for j := range 80 {
		r := j / 16
		t := bits.RotateLeft32(a+ripemdF(r, b, c, dd)+x[ripemdR[j]]+ripemdK[r], int(ripemdS[j])) + e
		a, e, dd, c, b = e, dd, bits.RotateLeft32(c, 10), b, t
		// The right line takes the functions in the opposite order.
		t = bits.RotateLeft32(aa+ripemdF(4-r, bb, cc, ddd)+x[ripemdRR[j]]+ripemdKK[r], int(ripemdSS[j])) + ee
		aa, ee, ddd, cc, bb = ee, ddd, bits.RotateLeft32(cc, 10), bb, t
	}
	d.h = [5]uint32{d.h[1] + c + ddd, d.h[2] + dd + ee, d.h[3] + e + aa, d.h[4] + a + bb, d.h[0] + b + cc}
}
