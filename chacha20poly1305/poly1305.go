package chacha20poly1305

import (
	"encoding/binary"
	"math/bits"
)

// poly1305 is the one-time authenticator of RFC 8439 2.5, on 64-bit limbs.
// Every operation is an addition, a multiplication or a shift, with no branch on
// the key or the accumulator.
type poly1305 struct {
	h0, h1, h2 uint64 // accumulator, partially reduced modulo 2^130-5
	r0, r1     uint64 // clamped multiplier
	s0, s1     uint64 // final addend
}

func (p *poly1305) init(key *[32]byte) {
	*p = poly1305{
		r0: binary.LittleEndian.Uint64(key[0:]) & 0x0ffffffc0fffffff,
		r1: binary.LittleEndian.Uint64(key[8:]) & 0x0ffffffc0ffffffc,
		s0: binary.LittleEndian.Uint64(key[16:]),
		s1: binary.LittleEndian.Uint64(key[24:]),
	}
}

// update takes in whole 16-byte blocks. The AEAD construction pads every input
// to that size, so no partial block occurs.
func (p *poly1305) update(msg []byte) {
	h0, h1, h2 := p.h0, p.h1, p.h2
	r0, r1 := p.r0, p.r1
	for ; len(msg) >= 16; msg = msg[16:] {
		var c uint64
		h0, c = bits.Add64(h0, binary.LittleEndian.Uint64(msg), 0)
		h1, c = bits.Add64(h1, binary.LittleEndian.Uint64(msg[8:]), c)
		h2 += c + 1

		// h * r. h2 is at most a few bits and the clamped limbs of r have their
		// top four bits clear, so the products with h2 fit in 64 bits and the
		// sums below cannot overflow.
		m0h, m0l := bits.Mul64(h0, r0)
		ah, al := bits.Mul64(h1, r0)
		bh, bl := bits.Mul64(h0, r1)
		m1l, c := bits.Add64(al, bl, 0)
		m1h := ah + bh + c
		ch, cl := bits.Mul64(h1, r1)
		m2l, c := bits.Add64(cl, h2*r0, 0)
		m2h := ch + c

		t1, c := bits.Add64(m1l, m0h, 0)
		t2, c := bits.Add64(m2l, m1h, c)
		t3 := h2*r1 + m2h + c

		// Reduce: 2^130 = 5 (mod p). What lies above bit 130 is added back
		// once times four (in place) and once times one.
		h0, h1, h2 = m0l, t1, t2&3
		cl, ch = t2&^3, t3
		h0, c = bits.Add64(h0, cl, 0)
		h1, c = bits.Add64(h1, ch, c)
		h2 += c
		cl, ch = cl>>2|ch<<62, ch>>2
		h0, c = bits.Add64(h0, cl, 0)
		h1, c = bits.Add64(h1, ch, c)
		h2 += c
	}
	p.h0, p.h1, p.h2 = h0, h1, h2
}

// updatePadded takes in msg followed by the zeros that complete its last block.
func (p *poly1305) updatePadded(msg []byte) {
	whole := len(msg) &^ 15
	p.update(msg[:whole])
	if whole < len(msg) {
		var last [16]byte
		copy(last[:], msg[whole:])
		p.update(last[:])
	}
}

func (p *poly1305) sum(tag *[16]byte) {
	// h is below 2p, so subtracting p once, if it does not borrow, reduces it.
	t0, b := bits.Sub64(p.h0, 0xfffffffffffffffb, 0)
	t1, b := bits.Sub64(p.h1, 0xffffffffffffffff, b)
	_, b = bits.Sub64(p.h2, 3, b)
	keep := -b // all ones if h was below p
	h0 := p.h0&keep | t0&^keep
	h1 := p.h1&keep | t1&^keep

	h0, c := bits.Add64(h0, p.s0, 0)
	h1, _ = bits.Add64(h1, p.s1, c)
	binary.LittleEndian.PutUint64(tag[0:], h0)
	binary.LittleEndian.PutUint64(tag[8:], h1)
}
