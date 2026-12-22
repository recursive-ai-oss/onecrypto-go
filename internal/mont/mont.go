// Package mont is arithmetic modulo an odd public number of at most 512 bits, in
// Montgomery form: the fields and group orders of the curves that have no
// special arithmetic of their own.
//
// The modulus is public. Every operation runs in time that depends on the
// modulus and on the length of the input, never on a value.
package mont

import (
	"encoding/binary"
	"encoding/hex"
	"math/bits"
)

// maxLimbs is the number of 64-bit words of the largest modulus.
const maxLimbs = 8

// Element is a number below a modulus, least significant word first. The words
// a modulus does not use are zero.
type Element [maxLimbs]uint64

// Modulus is an odd modulus and what multiplication modulo it needs.
type Modulus struct {
	n     int     // words
	m     Element // the modulus
	m0inv uint64  // -m^-1 mod 2^64
	one   Element // R mod m, with R = 2^(64n)
	rr    Element // R^2 mod m
}

// New returns the modulus written in big-endian hexadecimal, a multiple of 16
// digits long. It panics on anything else, as it is meant for constants.
func New(s string) *Modulus {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) == 0 || len(b)%8 != 0 || len(b) > 8*maxLimbs || b[len(b)-1]&1 == 0 {
		panic("mont: bad modulus")
	}
	m := &Modulus{n: len(b) / 8}
	words(&m.m, b)
	// Newton's iteration doubles the number of correct bits each round.
	inv := m.m[0]
	for range 5 {
		inv *= 2 - m.m[0]*inv
	}
	m.m0inv = -inv
	// R and R^2 mod m by doubling one.
	x := Element{1}
	for i := range 128 * m.n {
		if i == 64*m.n {
			m.one = x
		}
		m.Add(&x, &x, &x)
	}
	m.rr = x
	return m
}

// words reads big-endian bytes, a multiple of 8 long.
func words(z *Element, b []byte) {
	*z = Element{}
	for i := 0; len(b) > 0; i++ {
		z[i] = binary.BigEndian.Uint64(b[len(b)-8:])
		b = b[:len(b)-8]
	}
}

// Size is the length in bytes of the modulus and of an encoded element.
func (m *Modulus) Size() int { return 8 * m.n }

// One returns one in Montgomery form.
func (m *Modulus) One() Element { return m.one }

// reduce sets z to the value t + over*R, which is below 2m, reduced below m.
func (m *Modulus) reduce(z, t *Element, over uint64) {
	var d Element
	var borrow uint64
	for i := range m.n {
		d[i], borrow = bits.Sub64(t[i], m.m[i], borrow)
	}
	_, borrow = bits.Sub64(over, 0, borrow)
	Select(z, int(borrow), t, &d)
}

// Add sets z = x + y mod m.
func (m *Modulus) Add(z, x, y *Element) {
	var t Element
	var c uint64
	for i := range m.n {
		t[i], c = bits.Add64(x[i], y[i], c)
	}
	m.reduce(z, &t, c)
}

// Sub sets z = x - y mod m.
func (m *Modulus) Sub(z, x, y *Element) {
	var t Element
	var borrow, c uint64
	for i := range m.n {
		t[i], borrow = bits.Sub64(x[i], y[i], borrow)
	}
	add := -borrow
	for i := range m.n {
		t[i], c = bits.Add64(t[i], m.m[i]&add, c)
	}
	*z = t
}

// Mul sets z = x*y/R mod m: the product of two elements in Montgomery form, or
// of one in that form and one not, which gives a plain result.
func (m *Modulus) Mul(z, x, y *Element) {
	// Coarsely integrated operand scanning.
	var t [maxLimbs + 2]uint64
	n := m.n
	for i := range n {
		var carry, c uint64
		for j := range n {
			hi, lo := bits.Mul64(x[j], y[i])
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
	var r Element
	copy(r[:n], t[:n])
	m.reduce(z, &r, t[n])
}

// ToMont sets z = x*R mod m.
func (m *Modulus) ToMont(z, x *Element) { m.Mul(z, x, &m.rr) }

// FromMont sets z = x/R mod m.
func (m *Modulus) FromMont(z, x *Element) {
	one := Element{1}
	m.Mul(z, x, &one)
}

// SetBytes reads a big-endian number of exactly Size bytes. It returns 1 if the
// number is below m, and otherwise 0 and sets z to zero.
func (m *Modulus) SetBytes(z *Element, b []byte) int {
	if len(b) != m.Size() {
		*z = Element{}
		return 0
	}
	var x, zero Element
	words(&x, b)
	var borrow uint64
	for i := range m.n {
		_, borrow = bits.Sub64(x[i], m.m[i], borrow)
	}
	Select(z, int(borrow), &x, &zero)
	return int(borrow)
}

// Reduce sets z to the big-endian number b modulo m. b may have any length.
func (m *Modulus) Reduce(z *Element, b []byte) {
	size := m.Size()
	var acc Element
	buf := make([]byte, size)
	first := len(b) % size
	for len(b) > 0 {
		take := size
		if first != 0 {
			take, first = first, 0
		}
		clear(buf)
		copy(buf[size-take:], b)
		b = b[take:]
		var chunk Element
		words(&chunk, buf)
		// The chunk may exceed m; the trip through Montgomery form reduces it.
		m.ToMont(&chunk, &chunk)
		m.FromMont(&chunk, &chunk)
		m.ToMont(&acc, &acc) // acc * R, the weight of one chunk
		m.Add(&acc, &acc, &chunk)
	}
	clear(buf)
	*z = acc
}

// Bytes returns x, which is not in Montgomery form, as Size big-endian bytes.
func (m *Modulus) Bytes(x *Element) []byte {
	b := make([]byte, m.Size())
	for i := range m.n {
		binary.BigEndian.PutUint64(b[len(b)-8*(i+1):], x[i])
	}
	return b
}

// Exp sets z = x^e, x and z in Montgomery form. The exponent is public: the
// time taken depends on it.
func (m *Modulus) Exp(z, x *Element, e []byte) {
	r := m.one
	base := *x
	for _, b := range e {
		for i := 7; i >= 0; i-- {
			m.Mul(&r, &r, &r)
			if b>>i&1 == 1 {
				m.Mul(&r, &r, &base)
			}
		}
	}
	*z = r
}

// Invert sets z = 1/x, x and z in Montgomery form, for a prime modulus. The
// inverse of zero is zero.
func (m *Modulus) Invert(z, x *Element) {
	// Fermat: x^(m-2).
	var e Element
	borrow := uint64(2)
	for i := range m.n {
		e[i], borrow = bits.Sub64(m.m[i], borrow, 0)
	}
	m.Exp(z, x, m.Bytes(&e))
}

// Select sets z to a if cond is 1 and to b if cond is 0.
func Select(z *Element, cond int, a, b *Element) {
	mask := -uint64(cond)
	for i := range z {
		z[i] = b[i] ^ mask&(a[i]^b[i])
	}
}

// IsZero returns 1 if x is zero and 0 otherwise.
func IsZero(x *Element) int {
	var v uint64
	for _, w := range x {
		v |= w
	}
	return int(1 ^ (v|-v)>>63)
}

// Equal returns 1 if x and y are equal and 0 otherwise.
func Equal(x, y *Element) int {
	var d Element
	for i := range d {
		d[i] = x[i] ^ y[i]
	}
	return IsZero(&d)
}
