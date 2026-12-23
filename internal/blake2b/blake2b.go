// Package blake2b implements the BLAKE2b hash of RFC 7693, keyed or unkeyed,
// with digests of 1 to 64 bytes.
//
// Its running time depends on the lengths of the key and the input, never on
// their contents.
package blake2b

import (
	"encoding/binary"
	"hash"
	"math/bits"
)

const (
	// BlockSize is the input block size in bytes.
	BlockSize = 128
	// Size is the largest digest size in bytes.
	Size = 64
	// KeySize is the largest key size in bytes.
	KeySize = 64
)

// RFC 7693 2.6: the IV is that of SHA-512.
var iv = [8]uint64{
	0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
	0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
}

type digest struct {
	h      [8]uint64
	t      [2]uint64 // bytes compressed so far, low word first
	buf    [BlockSize]byte
	n      int // bytes buffered
	size   int
	key    [BlockSize]byte // the key block, zero padded
	keyLen int
}

var _ hash.Hash = (*digest)(nil)

// New returns a BLAKE2b hash with a digest of size bytes. A nil or empty key
// gives the unkeyed hash. It panics if size is not in 1 to 64 or the key is
// longer than 64 bytes; both are fixed by the calling code, never by input.
func New(size int, key []byte) hash.Hash {
	if size < 1 || size > Size || len(key) > KeySize {
		panic("blake2b: invalid digest or key size")
	}
	d := &digest{size: size, keyLen: len(key)}
	copy(d.key[:], key)
	d.Reset()
	return d
}

func (d *digest) Size() int      { return d.size }
func (d *digest) BlockSize() int { return BlockSize }

func (d *digest) Reset() {
	d.h = iv
	// RFC 7693 2.5: parameter block word 0 is 0x0101kknn.
	d.h[0] ^= 0x01010000 ^ uint64(d.keyLen)<<8 ^ uint64(d.size)
	d.t = [2]uint64{}
	d.buf = [BlockSize]byte{}
	d.n = 0
	if d.keyLen > 0 {
		// RFC 7693 3.3: the padded key is the first data block.
		d.buf = d.key
		d.n = BlockSize
	}
}

func (d *digest) Write(p []byte) (int, error) {
	written := len(p)
	// The last block is compressed differently, so a block is compressed only
	// once more input follows it: a full buffer stays until then.
	if d.n > 0 {
		c := copy(d.buf[d.n:], p)
		d.n += c
		p = p[c:]
		if len(p) == 0 {
			return written, nil
		}
		d.add(BlockSize)
		compress(&d.h, &d.buf, d.t, false)
		d.n = 0
	}
	// Whole blocks are hashed where they are.
	for len(p) > BlockSize {
		d.add(BlockSize)
		compress(&d.h, (*[BlockSize]byte)(p), d.t, false)
		p = p[BlockSize:]
	}
	d.n = copy(d.buf[:], p)
	return written, nil
}

func (d *digest) add(n int) {
	var carry uint64
	d.t[0], carry = bits.Add64(d.t[0], uint64(n), 0)
	d.t[1] += carry
}

func (d *digest) Sum(in []byte) []byte {
	c := *d // Sum must not change the running state.
	clear(c.buf[c.n:])
	c.add(c.n)
	compress(&c.h, &c.buf, c.t, true)
	var out [Size]byte
	for i, w := range c.h {
		binary.LittleEndian.PutUint64(out[8*i:], w)
	}
	return append(in, out[:c.size]...)
}

// compress is the function F of RFC 7693 3.2.
//
// The twelve rounds are written out, with the message schedule of RFC 7693 2.7
// applied by hand, so that the working vector and the message words are local
// values rather than array elements found through a table.
func compress(h *[8]uint64, block *[BlockSize]byte, t [2]uint64, last bool) {
	m0 := binary.LittleEndian.Uint64(block[0:])
	m1 := binary.LittleEndian.Uint64(block[8:])
	m2 := binary.LittleEndian.Uint64(block[16:])
	m3 := binary.LittleEndian.Uint64(block[24:])
	m4 := binary.LittleEndian.Uint64(block[32:])
	m5 := binary.LittleEndian.Uint64(block[40:])
	m6 := binary.LittleEndian.Uint64(block[48:])
	m7 := binary.LittleEndian.Uint64(block[56:])
	m8 := binary.LittleEndian.Uint64(block[64:])
	m9 := binary.LittleEndian.Uint64(block[72:])
	m10 := binary.LittleEndian.Uint64(block[80:])
	m11 := binary.LittleEndian.Uint64(block[88:])
	m12 := binary.LittleEndian.Uint64(block[96:])
	m13 := binary.LittleEndian.Uint64(block[104:])
	m14 := binary.LittleEndian.Uint64(block[112:])
	m15 := binary.LittleEndian.Uint64(block[120:])
	v0, v1, v2, v3, v4, v5, v6, v7 := h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]
	v8, v9, v10, v11 := iv[0], iv[1], iv[2], iv[3]
	v12, v13, v14, v15 := iv[4]^t[0], iv[5]^t[1], iv[6], iv[7]
	if last {
		v14 = ^v14
	}

	// Round 0.
	v0, v4, v8, v12 = g(v0, v4, v8, v12, m0, m1)
	v1, v5, v9, v13 = g(v1, v5, v9, v13, m2, m3)
	v2, v6, v10, v14 = g(v2, v6, v10, v14, m4, m5)
	v3, v7, v11, v15 = g(v3, v7, v11, v15, m6, m7)
	v0, v5, v10, v15 = g(v0, v5, v10, v15, m8, m9)
	v1, v6, v11, v12 = g(v1, v6, v11, v12, m10, m11)
	v2, v7, v8, v13 = g(v2, v7, v8, v13, m12, m13)
	v3, v4, v9, v14 = g(v3, v4, v9, v14, m14, m15)

	// Round 1.
	v0, v4, v8, v12 = g(v0, v4, v8, v12, m14, m10)
	v1, v5, v9, v13 = g(v1, v5, v9, v13, m4, m8)
	v2, v6, v10, v14 = g(v2, v6, v10, v14, m9, m15)
	v3, v7, v11, v15 = g(v3, v7, v11, v15, m13, m6)
	v0, v5, v10, v15 = g(v0, v5, v10, v15, m1, m12)
	v1, v6, v11, v12 = g(v1, v6, v11, v12, m0, m2)
	v2, v7, v8, v13 = g(v2, v7, v8, v13, m11, m7)
	v3, v4, v9, v14 = g(v3, v4, v9, v14, m5, m3)

	// Round 2.
	v0, v4, v8, v12 = g(v0, v4, v8, v12, m11, m8)
	v1, v5, v9, v13 = g(v1, v5, v9, v13, m12, m0)
	v2, v6, v10, v14 = g(v2, v6, v10, v14, m5, m2)
	v3, v7, v11, v15 = g(v3, v7, v11, v15, m15, m13)
	v0, v5, v10, v15 = g(v0, v5, v10, v15, m10, m14)
	v1, v6, v11, v12 = g(v1, v6, v11, v12, m3, m6)
	v2, v7, v8, v13 = g(v2, v7, v8, v13, m7, m1)
	v3, v4, v9, v14 = g(v3, v4, v9, v14, m9, m4)

	// Round 3.
	v0, v4, v8, v12 = g(v0, v4, v8, v12, m7, m9)
	v1, v5, v9, v13 = g(v1, v5, v9, v13, m3, m1)
	v2, v6, v10, v14 = g(v2, v6, v10, v14, m13, m12)
	v3, v7, v11, v15 = g(v3, v7, v11, v15, m11, m14)
	v0, v5, v10, v15 = g(v0, v5, v10, v15, m2, m6)
	v1, v6, v11, v12 = g(v1, v6, v11, v12, m5, m10)
	v2, v7, v8, v13 = g(v2, v7, v8, v13, m4, m0)
	v3, v4, v9, v14 = g(v3, v4, v9, v14, m15, m8)

	// Round 4.
	v0, v4, v8, v12 = g(v0, v4, v8, v12, m9, m0)
	v1, v5, v9, v13 = g(v1, v5, v9, v13, m5, m7)
	v2, v6, v10, v14 = g(v2, v6, v10, v14, m2, m4)
	v3, v7, v11, v15 = g(v3, v7, v11, v15, m10, m15)
	v0, v5, v10, v15 = g(v0, v5, v10, v15, m14, m1)
	v1, v6, v11, v12 = g(v1, v6, v11, v12, m11, m12)
	v2, v7, v8, v13 = g(v2, v7, v8, v13, m6, m8)
	v3, v4, v9, v14 = g(v3, v4, v9, v14, m3, m13)

	// Round 5.
	v0, v4, v8, v12 = g(v0, v4, v8, v12, m2, m12)
	v1, v5, v9, v13 = g(v1, v5, v9, v13, m6, m10)
	v2, v6, v10, v14 = g(v2, v6, v10, v14, m0, m11)
	v3, v7, v11, v15 = g(v3, v7, v11, v15, m8, m3)
	v0, v5, v10, v15 = g(v0, v5, v10, v15, m4, m13)
	v1, v6, v11, v12 = g(v1, v6, v11, v12, m7, m5)
	v2, v7, v8, v13 = g(v2, v7, v8, v13, m15, m14)
	v3, v4, v9, v14 = g(v3, v4, v9, v14, m1, m9)

	// Round 6.
	v0, v4, v8, v12 = g(v0, v4, v8, v12, m12, m5)
	v1, v5, v9, v13 = g(v1, v5, v9, v13, m1, m15)
	v2, v6, v10, v14 = g(v2, v6, v10, v14, m14, m13)
	v3, v7, v11, v15 = g(v3, v7, v11, v15, m4, m10)
	v0, v5, v10, v15 = g(v0, v5, v10, v15, m0, m7)
	v1, v6, v11, v12 = g(v1, v6, v11, v12, m6, m3)
	v2, v7, v8, v13 = g(v2, v7, v8, v13, m9, m2)
	v3, v4, v9, v14 = g(v3, v4, v9, v14, m8, m11)

	// Round 7.
	v0, v4, v8, v12 = g(v0, v4, v8, v12, m13, m11)
	v1, v5, v9, v13 = g(v1, v5, v9, v13, m7, m14)
	v2, v6, v10, v14 = g(v2, v6, v10, v14, m12, m1)
	v3, v7, v11, v15 = g(v3, v7, v11, v15, m3, m9)
	v0, v5, v10, v15 = g(v0, v5, v10, v15, m5, m0)
	v1, v6, v11, v12 = g(v1, v6, v11, v12, m15, m4)
	v2, v7, v8, v13 = g(v2, v7, v8, v13, m8, m6)
	v3, v4, v9, v14 = g(v3, v4, v9, v14, m2, m10)

	// Round 8.
	v0, v4, v8, v12 = g(v0, v4, v8, v12, m6, m15)
	v1, v5, v9, v13 = g(v1, v5, v9, v13, m14, m9)
	v2, v6, v10, v14 = g(v2, v6, v10, v14, m11, m3)
	v3, v7, v11, v15 = g(v3, v7, v11, v15, m0, m8)
	v0, v5, v10, v15 = g(v0, v5, v10, v15, m12, m2)
	v1, v6, v11, v12 = g(v1, v6, v11, v12, m13, m7)
	v2, v7, v8, v13 = g(v2, v7, v8, v13, m1, m4)
	v3, v4, v9, v14 = g(v3, v4, v9, v14, m10, m5)

	// Round 9.
	v0, v4, v8, v12 = g(v0, v4, v8, v12, m10, m2)
	v1, v5, v9, v13 = g(v1, v5, v9, v13, m8, m4)
	v2, v6, v10, v14 = g(v2, v6, v10, v14, m7, m6)
	v3, v7, v11, v15 = g(v3, v7, v11, v15, m1, m5)
	v0, v5, v10, v15 = g(v0, v5, v10, v15, m15, m11)
	v1, v6, v11, v12 = g(v1, v6, v11, v12, m9, m14)
	v2, v7, v8, v13 = g(v2, v7, v8, v13, m3, m12)
	v3, v4, v9, v14 = g(v3, v4, v9, v14, m13, m0)

	// Round 10.
	v0, v4, v8, v12 = g(v0, v4, v8, v12, m0, m1)
	v1, v5, v9, v13 = g(v1, v5, v9, v13, m2, m3)
	v2, v6, v10, v14 = g(v2, v6, v10, v14, m4, m5)
	v3, v7, v11, v15 = g(v3, v7, v11, v15, m6, m7)
	v0, v5, v10, v15 = g(v0, v5, v10, v15, m8, m9)
	v1, v6, v11, v12 = g(v1, v6, v11, v12, m10, m11)
	v2, v7, v8, v13 = g(v2, v7, v8, v13, m12, m13)
	v3, v4, v9, v14 = g(v3, v4, v9, v14, m14, m15)

	// Round 11.
	v0, v4, v8, v12 = g(v0, v4, v8, v12, m14, m10)
	v1, v5, v9, v13 = g(v1, v5, v9, v13, m4, m8)
	v2, v6, v10, v14 = g(v2, v6, v10, v14, m9, m15)
	v3, v7, v11, v15 = g(v3, v7, v11, v15, m13, m6)
	v0, v5, v10, v15 = g(v0, v5, v10, v15, m1, m12)
	v1, v6, v11, v12 = g(v1, v6, v11, v12, m0, m2)
	v2, v7, v8, v13 = g(v2, v7, v8, v13, m11, m7)
	v3, v4, v9, v14 = g(v3, v4, v9, v14, m5, m3)

	h[0] ^= v0 ^ v8
	h[1] ^= v1 ^ v9
	h[2] ^= v2 ^ v10
	h[3] ^= v3 ^ v11
	h[4] ^= v4 ^ v12
	h[5] ^= v5 ^ v13
	h[6] ^= v6 ^ v14
	h[7] ^= v7 ^ v15
}

// g is the mixing function of RFC 7693 3.1.
func g(a, b, c, d, x, y uint64) (uint64, uint64, uint64, uint64) {
	a += b + x
	d = bits.RotateLeft64(d^a, -32)
	c += d
	b = bits.RotateLeft64(b^c, -24)
	a += b + y
	d = bits.RotateLeft64(d^a, -16)
	c += d
	b = bits.RotateLeft64(b^c, -63)
	return a, b, c, d
}
