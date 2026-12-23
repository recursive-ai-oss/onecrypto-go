package ffdh

import (
	"encoding/binary"
	"math/bits"
)

// modulus is arithmetic modulo an odd public number of any size, in Montgomery
// form on 64-bit words, least significant first. Every operation takes time
// that depends on the size of the modulus, never on a value.
type modulus struct {
	m     []uint64
	m0inv uint64   // -m^-1 mod 2^64
	one   []uint64 // R mod m, with R = 2^(64 len(m))
	rr    []uint64 // R^2 mod m
}

// newModulus takes an odd number without leading zero bytes.
func newModulus(b []byte) *modulus {
	n := (len(b) + 7) / 8
	m := &modulus{m: make([]uint64, n)}
	setBytes(m.m, b)
	// Newton's iteration doubles the number of correct bits each round.
	inv := m.m[0]
	for range 5 {
		inv *= 2 - m.m[0]*inv
	}
	m.m0inv = -inv
	x := make([]uint64, n)
	x[0] = 1
	t := make([]uint64, n)
	for i := range 128 * n {
		if i == 64*n {
			m.one = append([]uint64(nil), x...)
		}
		var c uint64
		for j := range x {
			x[j], c = bits.Add64(x[j], x[j], c)
		}
		m.reduce(x, t, c)
	}
	m.rr = x
	return m
}

// setBytes reads a big-endian number of at most 8 len(z) bytes.
func setBytes(z []uint64, b []byte) {
	clear(z)
	for i := range b {
		z[i/8] |= uint64(b[len(b)-1-i]) << (8 * (i % 8))
	}
}

// bytes writes x into b, big-endian; the number fits.
func toBytes(b []byte, x []uint64) {
	var w [8]byte
	for i := 0; i < len(b); i += 8 {
		binary.BigEndian.PutUint64(w[:], x[i/8])
		n := min(8, len(b)-i)
		copy(b[len(b)-i-n:len(b)-i], w[8-n:])
	}
	clear(w[:])
}

// reduce subtracts m from z + over*R, which is below 2m, unless it is below m.
// scratch has the size of m.
func (m *modulus) reduce(z, scratch []uint64, over uint64) {
	d := scratch[:len(m.m)]
	z = z[:len(m.m)]
	var borrow uint64
	for i, w := range m.m {
		d[i], borrow = bits.Sub64(z[i], w, borrow)
	}
	_, borrow = bits.Sub64(over, 0, borrow)
	keep := -borrow
	for i := range z {
		z[i] = d[i] ^ keep&(d[i]^z[i])
	}
}

// mul sets z = x*y/R mod m, for x and y below m. t has two words more than m;
// z may be x or y.
func (m *modulus) mul(z, x, y, t []uint64) {
	n := len(m.m)
	x, y, z = x[:n], y[:n], z[:n]
	t = t[:n+2]
	clear(t)
	// Coarsely integrated operand scanning.
	for i := range n {
		var carry, c uint64
		yi := y[i]
		for j := range n {
			hi, lo := bits.Mul64(x[j], yi)
			lo, c = bits.Add64(lo, t[j], 0)
			hi += c
			lo, c = bits.Add64(lo, carry, 0)
			hi += c
			t[j], carry = lo, hi
		}
		t[n], c = bits.Add64(t[n], carry, 0)
		t[n+1] = c

		u := t[0] * m.m0inv
		hi, lo := bits.Mul64(u, m.m[0])
		_, c = bits.Add64(lo, t[0], 0)
		carry = hi + c
		for j := 1; j < n; j++ {
			hi, lo := bits.Mul64(u, m.m[j])
			lo, c = bits.Add64(lo, t[j], 0)
			hi += c
			lo, c = bits.Add64(lo, carry, 0)
			hi += c
			t[j-1], carry = lo, hi
		}
		t[n-1], c = bits.Add64(t[n], carry, 0)
		t[n] = t[n+1] + c
	}
	over := t[n]
	copy(z, t[:n])
	m.reduce(z, t[:n], over)
}

// exp returns base^e mod m for base below m and a secret big-endian exponent,
// whose length alone decides the steps: four squarings and one multiplication
// for every four bits, with the factor read from all of a table of sixteen.
func (m *modulus) exp(base []uint64, e []byte) []uint64 {
	n := len(m.m)
	t := make([]uint64, n+2)
	table := make([]uint64, 16*n)
	entry := func(i int) []uint64 { return table[i*n:][:n] }
	copy(entry(0), m.one)
	m.mul(entry(1), base, m.rr, t)
	for i := 2; i < 16; i++ {
		m.mul(entry(i), entry(i-1), entry(1), t)
	}
	acc := append([]uint64(nil), m.one...)
	factor := make([]uint64, n)
	for _, b := range e {
		for _, window := range [2]byte{b >> 4, b & 15} {
			for range 4 {
				m.mul(acc, acc, acc, t)
			}
			clear(factor)
			for i := range 16 {
				// All ones for the entry whose number is the window.
				mask := -((uint64(i^int(window)) - 1) >> 63)
				for j, w := range entry(i) {
					factor[j] |= w & mask
				}
			}
			m.mul(acc, acc, factor, t)
		}
	}
	clear(factor)
	factor[0] = 1
	m.mul(acc, acc, factor, t) // out of Montgomery form
	clear(table)
	clear(t)
	return acc
}
