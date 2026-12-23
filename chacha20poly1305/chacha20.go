package chacha20poly1305

import (
	"encoding/binary"
	"math/bits"
)

const chachaBlockSize = 64

// chachaState is the input of the ChaCha20 block function (RFC 8439 2.3): four
// constants, eight key words, the block counter and three nonce words.
type chachaState struct {
	in [16]uint32
	// The first column round leaves the second to fourth columns independent of
	// the block counter, so they are computed once: words 1, 5, 9, 13, then 2,
	// 6, 10, 14, then 3, 7, 11, 15.
	first [12]uint32
}

func newState(key *[KeySize]byte, nonce []byte) (s chachaState) {
	s.in[0], s.in[1], s.in[2], s.in[3] = 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
	for i := range 8 {
		s.in[4+i] = binary.LittleEndian.Uint32(key[4*i:])
	}
	for i := range 3 {
		s.in[13+i] = binary.LittleEndian.Uint32(nonce[4*i:])
	}
	for i := range 3 {
		c := s.first[4*i:][:4]
		c[0], c[1], c[2], c[3] = quarterRound(s.in[1+i], s.in[5+i], s.in[9+i], s.in[13+i])
	}
	return s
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

// xorBlock XORs the keystream block for the current counter with src into dst,
// which may be src.
func (s *chachaState) xorBlock(dst, src *[chachaBlockSize]byte) {
	x0, x4, x8, x12 := quarterRound(s.in[0], s.in[4], s.in[8], s.in[12])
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
		(uint64(x0+s.in[0])|uint64(x1+s.in[1])<<32))
	binary.LittleEndian.PutUint64(dst[8:], binary.LittleEndian.Uint64(src[8:])^
		(uint64(x2+s.in[2])|uint64(x3+s.in[3])<<32))
	binary.LittleEndian.PutUint64(dst[16:], binary.LittleEndian.Uint64(src[16:])^
		(uint64(x4+s.in[4])|uint64(x5+s.in[5])<<32))
	binary.LittleEndian.PutUint64(dst[24:], binary.LittleEndian.Uint64(src[24:])^
		(uint64(x6+s.in[6])|uint64(x7+s.in[7])<<32))
	binary.LittleEndian.PutUint64(dst[32:], binary.LittleEndian.Uint64(src[32:])^
		(uint64(x8+s.in[8])|uint64(x9+s.in[9])<<32))
	binary.LittleEndian.PutUint64(dst[40:], binary.LittleEndian.Uint64(src[40:])^
		(uint64(x10+s.in[10])|uint64(x11+s.in[11])<<32))
	binary.LittleEndian.PutUint64(dst[48:], binary.LittleEndian.Uint64(src[48:])^
		(uint64(x12+s.in[12])|uint64(x13+s.in[13])<<32))
	binary.LittleEndian.PutUint64(dst[56:], binary.LittleEndian.Uint64(src[56:])^
		(uint64(x14+s.in[14])|uint64(x15+s.in[15])<<32))
}

// xorKeyStream enciphers src into dst, which may be src, starting at the
// current counter and using up whole blocks.
func (s *chachaState) xorKeyStream(dst, src []byte) {
	for len(src) >= chachaBlockSize {
		s.xorBlock((*[chachaBlockSize]byte)(dst), (*[chachaBlockSize]byte)(src))
		s.in[12]++
		dst, src = dst[chachaBlockSize:], src[chachaBlockSize:]
	}
	if len(src) > 0 {
		var last [chachaBlockSize]byte
		copy(last[:], src)
		s.xorBlock(&last, &last)
		s.in[12]++
		copy(dst, last[:len(src)])
		clear(last[:])
	}
}
