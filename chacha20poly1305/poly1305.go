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
	// The clamping leaves r0 and r1 below 2^60 and r1 a multiple of 4. With
	// 2^130 = 5 (mod p), r1 * 2^128 is then (r1/4)*5, so the products that would
	// land at 2^128 and above are folded down before they are computed.
	s1 := r1 + r1>>2 // below 2^61
	for ; len(msg) >= 16; msg = msg[16:] {
		var c uint64
		h0, c = bits.Add64(h0, binary.LittleEndian.Uint64(msg), 0)
		h1, c = bits.Add64(h1, binary.LittleEndian.Uint64(msg[8:]), c)
		h2 += c + 1

		// h * r. On entry to the loop h2 is at most 4, so here it is at most 6,
		// and h2*s1 and h2*r0 are below 2^64. The two 128-bit sums are below
		// 2^126.
		d0h, d0l := bits.Mul64(h0, r0)
		ah, al := bits.Mul64(h1, s1)
		d0l, c = bits.Add64(d0l, al, 0)
		d0h += ah + c

		d1h, d1l := bits.Mul64(h0, r1)
		ah, al = bits.Mul64(h1, r0)
		d1l, c = bits.Add64(d1l, al, 0)
		d1h += ah + c
		d1l, c = bits.Add64(d1l, h2*s1, 0)
		d1h += c

		t1, c := bits.Add64(d1l, d0h, 0)
		t2 := h2*r0 + d1h + c // below 2^63 + 2^62 + 1

		// Reduce what lies at 2^130 and above: it is worth five times as much at
		// the bottom, that is itself times four (t2&^3) plus itself once. The
		// sum is below 2^64.
		h0, c = bits.Add64(d0l, t2&^3+t2>>2, 0)
		h1, c = bits.Add64(t1, 0, c)
		h2 = t2&3 + c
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
