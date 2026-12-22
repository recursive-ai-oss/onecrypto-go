// Package field448 is arithmetic modulo p = 2^448 - 2^224 - 1, the field of
// curve448 and edwards448 (RFC 7748 4.2).
//
// Every operation runs in constant time: no branch or index depends on a value.
package field448

import (
	"encoding/binary"
	"math/bits"
)

// Size is the length of an encoded element.
const Size = 56

// Element is a field element in eight limbs of 56 bits, least significant
// first. Limbs may exceed 56 bits slightly, and the value may exceed p: every
// operation takes and returns that loose form, and only Bytes reduces fully.
// The zero value is zero.
type Element [8]uint64

const mask = 1<<56 - 1

// SetOne sets z to one.
func (z *Element) SetOne() *Element {
	*z = Element{1}
	return z
}

// carry brings the limbs of z back under 2^56 plus a little. The carry out of
// the top limb stands for 2^448, which is 2^224 + 1 modulo p.
func (z *Element) carry() *Element {
	var c [8]uint64
	for i := range z {
		c[i] = z[i] >> 56
		z[i] &= mask
	}
	z[0] += c[7]
	z[4] += c[7]
	for i := 1; i < 8; i++ {
		z[i] += c[i-1]
	}
	return z
}

// Add sets z = x + y.
func (z *Element) Add(x, y *Element) *Element {
	for i := range z {
		z[i] = x[i] + y[i]
	}
	return z.carry()
}

// Subtract sets z = x - y.
func (z *Element) Subtract(x, y *Element) *Element {
	// Adding 2p keeps every limb from going below zero.
	for i := range z {
		z[i] = x[i] + 2*mask - y[i]
	}
	z[4] -= 2
	return z.carry()
}

// Negate sets z = -x.
func (z *Element) Negate(x *Element) *Element {
	var zero Element
	return z.Subtract(&zero, x)
}

type uint128 struct{ hi, lo uint64 }

func (a *uint128) addMul(x, y uint64) {
	hi, lo := bits.Mul64(x, y)
	var c uint64
	a.lo, c = bits.Add64(a.lo, lo, 0)
	a.hi, _ = bits.Add64(a.hi, hi, c)
}

func (a uint128) add(b uint128) uint128 {
	lo, c := bits.Add64(a.lo, b.lo, 0)
	hi, _ := bits.Add64(a.hi, b.hi, c)
	return uint128{hi, lo}
}

func (a uint128) sub(b uint128) uint128 {
	lo, c := bits.Sub64(a.lo, b.lo, 0)
	hi, _ := bits.Sub64(a.hi, b.hi, c)
	return uint128{hi, lo}
}

// Multiply sets z = x * y.
//
// With f = 2^224 the modulus is f^2 - f - 1, so splitting both factors in
// halves x0 + x1*f gives (x0*y0 + x1*y1) + ((x0+x1)*(y0+y1) - x0*y0)*f: three
// half-size products in place of four.
func (z *Element) Multiply(x, y *Element) *Element {
	var xs, ys [4]uint64
	for i := range 4 {
		xs[i] = x[i] + x[i+4]
		ys[i] = y[i] + y[i+4]
	}
	// low = x0*y0 + x1*y1 and high = (x0+x1)*(y0+y1) - x0*y0, seven
	// coefficients each; no coefficient of high is negative.
	var low, high [7]uint128
	for i := range 4 {
		for j := range 4 {
			var first uint128
			first.addMul(x[i], y[j])
			low[i+j] = low[i+j].add(first)
			low[i+j].addMul(x[i+4], y[j+4])
			high[i+j].addMul(xs[i], ys[j])
			high[i+j] = high[i+j].sub(first)
		}
	}
	// Coefficients 4 to 6 of each half stand one factor f higher, and
	// f^2 = f + 1.
	var r [8]uint128
	for i := range 4 {
		r[i] = low[i]
		r[i+4] = high[i]
	}
	for i := range 3 {
		r[i] = r[i].add(high[i+4])
		r[i+4] = r[i+4].add(low[i+4]).add(high[i+4])
	}
	var c uint64
	for i := range r {
		v := r[i].add(uint128{0, c})
		z[i] = v.lo & mask
		c = v.hi<<8 | v.lo>>56
	}
	z[0] += c
	z[4] += c
	return z.carry()
}

// Square sets z = x * x.
func (z *Element) Square(x *Element) *Element { return z.Multiply(x, x) }

// squareTimes sets z = x^(2^n), n >= 1.
func (z *Element) squareTimes(x *Element, n int) *Element {
	z.Square(x)
	for range n - 1 {
		z.Square(z)
	}
	return z
}

// PowP34 sets z = x^((p-3)/4), from which both inverses and square roots
// follow.
func (z *Element) PowP34(x *Element) *Element {
	// tN is x^(2^N - 1).
	var t1, t2, t3, t6, t12, t24, t27, t54, t108, t111, t222, t223, t Element
	t1 = *x
	t2.Multiply(t.Square(&t1), &t1)
	t3.Multiply(t.Square(&t2), &t1)
	t6.Multiply(t.squareTimes(&t3, 3), &t3)
	t12.Multiply(t.squareTimes(&t6, 6), &t6)
	t24.Multiply(t.squareTimes(&t12, 12), &t12)
	t27.Multiply(t.squareTimes(&t24, 3), &t3)
	t54.Multiply(t.squareTimes(&t27, 27), &t27)
	t108.Multiply(t.squareTimes(&t54, 54), &t54)
	t111.Multiply(t.squareTimes(&t108, 3), &t3)
	t222.Multiply(t.squareTimes(&t111, 111), &t111)
	t223.Multiply(t.Square(&t222), &t1)
	// (p-3)/4 = 2^446 - 2^222 - 1 = (2^223 - 1)*2^223 + (2^222 - 1).
	return z.Multiply(t.squareTimes(&t223, 223), &t222)
}

// Invert sets z = 1/x, or zero if x is zero.
func (z *Element) Invert(x *Element) *Element {
	// p - 2 = 4*(p-3)/4 + 1.
	var t Element
	t.PowP34(x)
	t.squareTimes(&t, 2)
	return z.Multiply(&t, x)
}

// SetBytes sets z to the little-endian integer b, which must be Size bytes
// long. It returns 1 if the value is below p and 0 otherwise; z is set, and
// stands for the value modulo p, either way.
func (z *Element) SetBytes(b []byte) int {
	_ = b[Size-1]
	for i := range z {
		var w [8]byte
		copy(w[:7], b[7*i:])
		z[i] = binary.LittleEndian.Uint64(w[:])
	}
	// The value is at least p exactly when adding 2^448 - p = 2^224 + 1
	// carries out of 448 bits.
	c := uint64(1)
	for i := range z {
		v := z[i] + c
		if i == 4 {
			v++
		}
		c = v >> 56
	}
	return int(1 - c)
}

// Bytes returns the canonical encoding of z.
func (z *Element) Bytes() [Size]byte {
	t := *z
	t.carry()
	// Normalise every limb, folding the carry out of the top back in. It
	// cannot carry out a second time.
	var c uint64
	for i := range t {
		t[i] += c
		c = t[i] >> 56
		t[i] &= mask
	}
	t[0] += c
	t[4] += c
	c = 0
	for i := range t {
		t[i] += c
		c = t[i] >> 56
		t[i] &= mask
	}
	// Subtract p once if t is at least p: t + 2^224 + 1 then carries.
	u := t
	c = 1
	for i := range u {
		u[i] += c
		if i == 4 {
			u[i]++
		}
		c = u[i] >> 56
		u[i] &= mask
	}
	t.Select(&u, &t, int(c))
	var out [Size]byte
	for i := range t {
		var w [8]byte
		binary.LittleEndian.PutUint64(w[:], t[i])
		copy(out[7*i:], w[:7])
	}
	return out
}

// Select sets z to a if cond is 1 and to b if cond is 0.
func (z *Element) Select(a, b *Element, cond int) *Element {
	m := -uint64(cond)
	for i := range z {
		z[i] = b[i] ^ m&(a[i]^b[i])
	}
	return z
}

// Swap exchanges a and b if cond is 1 and leaves them if cond is 0.
func Swap(a, b *Element, cond int) {
	m := -uint64(cond)
	for i := range a {
		t := m & (a[i] ^ b[i])
		a[i] ^= t
		b[i] ^= t
	}
}

// IsZero returns 1 if z is zero modulo p and 0 otherwise.
func (z *Element) IsZero() int {
	b := z.Bytes()
	var v byte
	for _, x := range b {
		v |= x
	}
	return int((uint32(v) - 1) >> 31)
}

// Equal returns 1 if z and x are equal modulo p and 0 otherwise.
func (z *Element) Equal(x *Element) int {
	var d Element
	return d.Subtract(z, x).IsZero()
}

// IsOdd returns the lowest bit of the canonical value of z.
func (z *Element) IsOdd() int {
	b := z.Bytes()
	return int(b[0] & 1)
}
