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

// RFC 7693 2.7: the message schedule; rounds 10 and 11 repeat rows 0 and 1.
var sigma = [12][16]byte{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
	{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
	{11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
	{7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
	{9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
	{2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
	{12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
	{13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
	{6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
	{10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
	{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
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
	for len(p) > 0 {
		// A full buffer is compressed only once more input follows,
		// because the last block is compressed differently.
		if d.n == BlockSize {
			d.add(BlockSize)
			compress(&d.h, &d.buf, d.t, false)
			d.n = 0
		}
		c := copy(d.buf[d.n:], p)
		d.n += c
		p = p[c:]
	}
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
func compress(h *[8]uint64, block *[BlockSize]byte, t [2]uint64, last bool) {
	var m [16]uint64
	for i := range m {
		m[i] = binary.LittleEndian.Uint64(block[8*i:])
	}
	var v [16]uint64
	copy(v[:8], h[:])
	copy(v[8:], iv[:])
	v[12] ^= t[0]
	v[13] ^= t[1]
	if last {
		v[14] = ^v[14]
	}
	for i := range sigma {
		s := &sigma[i]
		g(&v, 0, 4, 8, 12, m[s[0]], m[s[1]])
		g(&v, 1, 5, 9, 13, m[s[2]], m[s[3]])
		g(&v, 2, 6, 10, 14, m[s[4]], m[s[5]])
		g(&v, 3, 7, 11, 15, m[s[6]], m[s[7]])
		g(&v, 0, 5, 10, 15, m[s[8]], m[s[9]])
		g(&v, 1, 6, 11, 12, m[s[10]], m[s[11]])
		g(&v, 2, 7, 8, 13, m[s[12]], m[s[13]])
		g(&v, 3, 4, 9, 14, m[s[14]], m[s[15]])
	}
	for i := range h {
		h[i] ^= v[i] ^ v[i+8]
	}
}

// g is the mixing function of RFC 7693 3.1.
func g(v *[16]uint64, a, b, c, d int, x, y uint64) {
	v[a] += v[b] + x
	v[d] = bits.RotateLeft64(v[d]^v[a], -32)
	v[c] += v[d]
	v[b] = bits.RotateLeft64(v[b]^v[c], -24)
	v[a] += v[b] + y
	v[d] = bits.RotateLeft64(v[d]^v[a], -16)
	v[c] += v[d]
	v[b] = bits.RotateLeft64(v[b]^v[c], -63)
}
