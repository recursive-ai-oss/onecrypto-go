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
// first. Limbs may exceed 56 bits slightly, up to 2^56 + 2^9, and the value may
// exceed p: every operation takes and returns that loose form, and only Bytes
// reduces fully.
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
	return z.setCarried(z[0], z[1], z[2], z[3], z[4], z[5], z[6], z[7])
}

// setCarried sets z to the limbs t0 to t7, which may use all 64 bits less one,
// after one parallel carry.
func (z *Element) setCarried(t0, t1, t2, t3, t4, t5, t6, t7 uint64) *Element {
	z[0] = t0&mask + t7>>56
	z[1] = t1&mask + t0>>56
	z[2] = t2&mask + t1>>56
	z[3] = t3&mask + t2>>56
	z[4] = t4&mask + t3>>56 + t7>>56
	z[5] = t5&mask + t4>>56
	z[6] = t6&mask + t5>>56
	z[7] = t7&mask + t6>>56
	return z
}

// Add sets z = x + y.
func (z *Element) Add(x, y *Element) *Element {
	return z.setCarried(x[0]+y[0], x[1]+y[1], x[2]+y[2], x[3]+y[3],
		x[4]+y[4], x[5]+y[5], x[6]+y[6], x[7]+y[7])
}

// Subtract sets z = x - y.
func (z *Element) Subtract(x, y *Element) *Element {
	// Adding 2p keeps every limb from going below zero.
	const two, two4 = 2 * mask, 2*mask - 2
	return z.setCarried(x[0]+two-y[0], x[1]+two-y[1], x[2]+two-y[2], x[3]+two-y[3],
		x[4]+two4-y[4], x[5]+two-y[5], x[6]+two-y[6], x[7]+two-y[7])
}

// Negate sets z = -x.
func (z *Element) Negate(x *Element) *Element {
	var zero Element
	return z.Subtract(&zero, x)
}

// uint128 is a column of a product. Sums and differences wrap modulo 2^128,
// so an intermediate value may be negative as long as the column is not.
type uint128 struct{ lo, hi uint64 }

func mul(x, y uint64) uint128 {
	hi, lo := bits.Mul64(x, y)
	return uint128{lo, hi}
}

func (a uint128) addMul(x, y uint64) uint128 {
	hi, lo := bits.Mul64(x, y)
	lo, c := bits.Add64(lo, a.lo, 0)
	hi, _ = bits.Add64(hi, a.hi, c)
	return uint128{lo, hi}
}

func (a uint128) add(b uint128) uint128 {
	lo, c := bits.Add64(a.lo, b.lo, 0)
	hi, _ := bits.Add64(a.hi, b.hi, c)
	return uint128{lo, hi}
}

func (a uint128) sub(b uint128) uint128 {
	lo, c := bits.Sub64(a.lo, b.lo, 0)
	hi, _ := bits.Sub64(a.hi, b.hi, c)
	return uint128{lo, hi}
}

// addCarry returns the low 56 bits of a + c and the rest, which must fit in 64
// bits.
func (a uint128) addCarry(c uint64) (limb, carry uint64) {
	lo, cc := bits.Add64(a.lo, c, 0)
	hi := a.hi + cc
	return lo & mask, hi<<8 | lo>>56
}

// setColumns sets z to the value of eight columns of weight 2^56i, each below
// 2^119.
func (z *Element) setColumns(r0, r1, r2, r3, r4, r5, r6, r7 uint128) *Element {
	z0, c := r0.addCarry(0)
	z1, c := r1.addCarry(c)
	z2, c := r2.addCarry(c)
	z3, c := r3.addCarry(c)
	z4, c := r4.addCarry(c)
	z5, c := r5.addCarry(c)
	z6, c := r6.addCarry(c)
	z7, c := r7.addCarry(c)
	z0 += c
	z4 += c
	z[0], z[1] = z0&mask, z1+z0>>56
	z[2], z[3] = z2, z3
	z[4], z[5] = z4&mask, z5+z4>>56
	z[6], z[7] = z6, z7
	return z
}

// Multiply sets z = x * y.
//
// With f = 2^224 the modulus is f^2 - f - 1, so splitting the factors in halves
// x = a + b f and y = c + d f, with s = a + b and t = c + d, gives
// (ac + bd) + (st - ac) f: three half-size products in place of four. The top
// three of the seven columns of each half stand one factor f higher, and
// f^2 = f + 1, so with S(k) for the column k of a half-size product:
//
//	r[k]   = ac(k) + bd(k) + st(k+4) - ac(k+4)
//	r[k+4] = st(k) - ac(k) + st(k+4) + bd(k+4)
//
// Limbs of x and y are below 2^57, so those of s and t are below 2^58 and no
// column reaches 2^119.
func (z *Element) Multiply(x, y *Element) *Element {
	a0, a1, a2, a3, b0, b1, b2, b3 := x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7]
	c0, c1, c2, c3, d0, d1, d2, d3 := y[0], y[1], y[2], y[3], y[4], y[5], y[6], y[7]
	s0, s1, s2, s3 := a0+b0, a1+b1, a2+b2, a3+b3
	t0, t1, t2, t3 := c0+d0, c1+d1, c2+d2, c3+d3

	ac := mul(a0, c0)
	st := mul(s1, t3).addMul(s2, t2).addMul(s3, t1)
	r0 := ac.addMul(b0, d0).add(st).sub(mul(a1, c3).addMul(a2, c2).addMul(a3, c1))
	r4 := st.sub(ac).addMul(s0, t0).addMul(b1, d3).addMul(b2, d2).addMul(b3, d1)

	ac = mul(a0, c1).addMul(a1, c0)
	st = mul(s2, t3).addMul(s3, t2)
	r1 := ac.addMul(b0, d1).addMul(b1, d0).add(st).sub(mul(a2, c3).addMul(a3, c2))
	r5 := st.sub(ac).addMul(s0, t1).addMul(s1, t0).addMul(b2, d3).addMul(b3, d2)

	ac = mul(a0, c2).addMul(a1, c1).addMul(a2, c0)
	st = mul(s3, t3)
	r2 := ac.addMul(b0, d2).addMul(b1, d1).addMul(b2, d0).add(st).sub(mul(a3, c3))
	r6 := st.sub(ac).addMul(s0, t2).addMul(s1, t1).addMul(s2, t0).addMul(b3, d3)

	ac = mul(a0, c3).addMul(a1, c2).addMul(a2, c1).addMul(a3, c0)
	r3 := ac.addMul(b0, d3).addMul(b1, d2).addMul(b2, d1).addMul(b3, d0)
	r7 := mul(s0, t3).addMul(s1, t2).addMul(s2, t1).addMul(s3, t0).sub(ac)

	return z.setColumns(r0, r1, r2, r3, r4, r5, r6, r7)
}

// Square sets z = x * x: Multiply with equal factors, where each cross product
// is computed once and doubled.
func (z *Element) Square(x *Element) *Element {
	a0, a1, a2, a3, b0, b1, b2, b3 := x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7]
	s0, s1, s2, s3 := a0+b0, a1+b1, a2+b2, a3+b3

	ac := mul(a0, a0)
	st := mul(2*s1, s3).addMul(s2, s2)
	r0 := ac.addMul(b0, b0).add(st).sub(mul(2*a1, a3).addMul(a2, a2))
	r4 := st.sub(ac).addMul(s0, s0).addMul(2*b1, b3).addMul(b2, b2)

	ac = mul(2*a0, a1)
	st = mul(2*s2, s3)
	r1 := ac.addMul(2*b0, b1).add(st).sub(mul(2*a2, a3))
	r5 := st.sub(ac).addMul(2*s0, s1).addMul(2*b2, b3)

	ac = mul(2*a0, a2).addMul(a1, a1)
	st = mul(s3, s3)
	r2 := ac.addMul(2*b0, b2).addMul(b1, b1).add(st).sub(mul(a3, a3))
	r6 := st.sub(ac).addMul(2*s0, s2).addMul(s1, s1).addMul(b3, b3)

	ac = mul(2*a0, a3).addMul(2*a1, a2)
	r3 := ac.addMul(2*b0, b3).addMul(2*b1, b2)
	r7 := mul(2*s0, s3).addMul(2*s1, s2).sub(ac)

	return z.setColumns(r0, r1, r2, r3, r4, r5, r6, r7)
}

// MultiplySmall sets z = x * n.
func (z *Element) MultiplySmall(x *Element, n uint32) *Element {
	m := uint64(n)
	return z.setColumns(mul(x[0], m), mul(x[1], m), mul(x[2], m), mul(x[3], m),
		mul(x[4], m), mul(x[5], m), mul(x[6], m), mul(x[7], m))
}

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
