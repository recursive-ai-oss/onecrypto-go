// Package blowfish is the Blowfish block cipher as published by B. Schneier,
// "Description of a New Variable-Length Key, 64-Bit Block Cipher (Blowfish)",
// Fast Software Encryption 1993.
//
// The S-boxes are indexed with bytes derived from the key and the data, in the
// key schedule and in every round, as the algorithm defines. An observer of the
// processor cache can learn something about both.
package blowfish

import "encoding/binary"

// BlockSize is the block size in bytes.
const BlockSize = 8

const rounds = 16

// Cipher is an expanded key.
type Cipher struct {
	p [rounds + 2]uint32
	s [4][256]uint32
}

// New expands key, which must not be empty. Only the first 72 bytes take part.
// The range of key sizes a caller should accept is the caller's to enforce.
func New(key []byte) *Cipher {
	c := &Cipher{p: initP, s: initS}
	k := 0
	for i := range c.p {
		var w uint32
		for range 4 {
			w = w<<8 | uint32(key[k])
			if k++; k == len(key) {
				k = 0
			}
		}
		c.p[i] ^= w
	}
	var l, r uint32
	for i := 0; i < len(c.p); i += 2 {
		l, r = c.encrypt(l, r)
		c.p[i], c.p[i+1] = l, r
	}
	for i := range c.s {
		for j := 0; j < len(c.s[i]); j += 2 {
			l, r = c.encrypt(l, r)
			c.s[i][j], c.s[i][j+1] = l, r
		}
	}
	return c
}

func (c *Cipher) f(x uint32) uint32 {
	return (c.s[0][x>>24] + c.s[1][x>>16&0xff] ^ c.s[2][x>>8&0xff]) + c.s[3][x&0xff]
}

func (c *Cipher) encrypt(l, r uint32) (uint32, uint32) {
	for i := 0; i < rounds; i += 2 {
		l ^= c.p[i]
		r ^= c.f(l)
		r ^= c.p[i+1]
		l ^= c.f(r)
	}
	return r ^ c.p[rounds+1], l ^ c.p[rounds]
}

func (c *Cipher) decrypt(l, r uint32) (uint32, uint32) {
	for i := rounds + 1; i > 1; i -= 2 {
		l ^= c.p[i]
		r ^= c.f(l)
		r ^= c.p[i-1]
		l ^= c.f(r)
	}
	return r ^ c.p[0], l ^ c.p[1]
}

// Encrypt enciphers the first block of src into dst, which may be src.
func (c *Cipher) Encrypt(dst, src []byte) {
	l, r := c.encrypt(binary.BigEndian.Uint32(src), binary.BigEndian.Uint32(src[4:]))
	put(dst, l, r)
}

// Decrypt deciphers the first block of src into dst, which may be src.
func (c *Cipher) Decrypt(dst, src []byte) {
	l, r := c.decrypt(binary.BigEndian.Uint32(src), binary.BigEndian.Uint32(src[4:]))
	put(dst, l, r)
}

func put(dst []byte, l, r uint32) {
	_ = dst[BlockSize-1]
	binary.BigEndian.PutUint32(dst, l)
	binary.BigEndian.PutUint32(dst[4:], r)
}
