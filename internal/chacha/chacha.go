// Package chacha is the ChaCha20 block function, shared by the stream cipher
// and the AEAD. Every operation is an addition, a rotation or an XOR at a fixed
// position: no branch or index depends on the key or the data.
package chacha

import (
	"encoding/binary"
	"math/bits"
)

// BlockSize is the length of one block of keystream.
const BlockSize = 64

// State is the input of the block function (RFC 8439 2.3): four constants,
// eight key words, and four words that hold the block counter and the nonce.
type State struct {
	In [16]uint32
	// The first column round leaves the columns that do not hold the low word of
	// the counter independent of it, so they are computed once: words 1, 5, 9,
	// 13, then 2, 6, 10, 14, then 3, 7, 11, 15.
	first [12]uint32
}

// New returns the state at block 0. A nonce of 12 bytes leaves a 32-bit counter
// in word 12 (RFC 8439 2.3); one of 8 bytes leaves a 64-bit counter in words 12
// and 13, the original form of the cipher. The caller checks the length.
func New(key *[32]byte, nonce []byte) (s State) {
	s.In[0], s.In[1], s.In[2], s.In[3] = 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
	for i := range 8 {
		s.In[4+i] = binary.LittleEndian.Uint32(key[4*i:])
	}
	s.SetNonce(nonce)
	return s
}

// SetNonce replaces the nonce and returns to block 0.
func (s *State) SetNonce(nonce []byte) {
	s.In[12], s.In[13] = 0, 0
	first := 16 - len(nonce)/4
	for i := range len(nonce) / 4 {
		s.In[first+i] = binary.LittleEndian.Uint32(nonce[4*i:])
	}
	for i := range 3 {
		s.column(i)
	}
}

// SetCounter64 sets the counter of a state made with an 8-byte nonce. The high
// word is part of a column that is computed ahead.
func (s *State) SetCounter64(counter uint64) {
	s.In[12], s.In[13] = uint32(counter), uint32(counter>>32)
	s.column(0)
}

func (s *State) column(i int) {
	c := s.first[4*i:][:4]
	c[0], c[1], c[2], c[3] = quarterRound(s.In[1+i], s.In[5+i], s.In[9+i], s.In[13+i])
}

func quarterRound(a, b, c, d uint32) (uint32, uint32, uint32, uint32) {
	a += b
	d = bits.RotateLeft32(d^a, 16)
	c += d
	b = bits.RotateLeft32(b^c, 12)
	a += b
	d = bits.RotateLeft32(d^a, 8)
	c += d
	b = bits.RotateLeft32(b^c, 7)
	return a, b, c, d
}

// XORBlock XORs the keystream block for the current counter with src into dst,
// which may be src.
func (s *State) XORBlock(dst, src *[BlockSize]byte) {
	x0, x4, x8, x12 := quarterRound(s.In[0], s.In[4], s.In[8], s.In[12])
	x1, x5, x9, x13 := s.first[0], s.first[1], s.first[2], s.first[3]
	x2, x6, x10, x14 := s.first[4], s.first[5], s.first[6], s.first[7]
	x3, x7, x11, x15 := s.first[8], s.first[9], s.first[10], s.first[11]

	// The diagonal round that completes the first double round.
	x0, x5, x10, x15 = quarterRound(x0, x5, x10, x15)
	x1, x6, x11, x12 = quarterRound(x1, x6, x11, x12)
	x2, x7, x8, x13 = quarterRound(x2, x7, x8, x13)
	x3, x4, x9, x14 = quarterRound(x3, x4, x9, x14)

	for range 9 {
		x0, x4, x8, x12 = quarterRound(x0, x4, x8, x12)
		x1, x5, x9, x13 = quarterRound(x1, x5, x9, x13)
		x2, x6, x10, x14 = quarterRound(x2, x6, x10, x14)
		x3, x7, x11, x15 = quarterRound(x3, x7, x11, x15)
		x0, x5, x10, x15 = quarterRound(x0, x5, x10, x15)
		x1, x6, x11, x12 = quarterRound(x1, x6, x11, x12)
		x2, x7, x8, x13 = quarterRound(x2, x7, x8, x13)
		x3, x4, x9, x14 = quarterRound(x3, x4, x9, x14)
	}

	// Add the input and XOR two words of the block at a time.
	binary.LittleEndian.PutUint64(dst[0:], binary.LittleEndian.Uint64(src[0:])^
		(uint64(x0+s.In[0])|uint64(x1+s.In[1])<<32))
	binary.LittleEndian.PutUint64(dst[8:], binary.LittleEndian.Uint64(src[8:])^
		(uint64(x2+s.In[2])|uint64(x3+s.In[3])<<32))
	binary.LittleEndian.PutUint64(dst[16:], binary.LittleEndian.Uint64(src[16:])^
		(uint64(x4+s.In[4])|uint64(x5+s.In[5])<<32))
	binary.LittleEndian.PutUint64(dst[24:], binary.LittleEndian.Uint64(src[24:])^
		(uint64(x6+s.In[6])|uint64(x7+s.In[7])<<32))
	binary.LittleEndian.PutUint64(dst[32:], binary.LittleEndian.Uint64(src[32:])^
		(uint64(x8+s.In[8])|uint64(x9+s.In[9])<<32))
	binary.LittleEndian.PutUint64(dst[40:], binary.LittleEndian.Uint64(src[40:])^
		(uint64(x10+s.In[10])|uint64(x11+s.In[11])<<32))
	binary.LittleEndian.PutUint64(dst[48:], binary.LittleEndian.Uint64(src[48:])^
		(uint64(x12+s.In[12])|uint64(x13+s.In[13])<<32))
	binary.LittleEndian.PutUint64(dst[56:], binary.LittleEndian.Uint64(src[56:])^
		(uint64(x14+s.In[14])|uint64(x15+s.In[15])<<32))
}

// XORKeyStream enciphers src into dst, which may be src, starting at the
// current counter and using up whole blocks. It advances word 12 only, so the
// caller keeps a call from wrapping it where word 13 is part of the counter.
func (s *State) XORKeyStream(dst, src []byte) {
	for len(src) >= BlockSize {
		s.XORBlock((*[BlockSize]byte)(dst), (*[BlockSize]byte)(src))
		s.In[12]++
		dst, src = dst[BlockSize:], src[BlockSize:]
	}
	if len(src) > 0 {
		var last [BlockSize]byte
		copy(last[:], src)
		s.XORBlock(&last, &last)
		s.In[12]++
		copy(dst, last[:len(src)])
		clear(last[:])
	}
}
