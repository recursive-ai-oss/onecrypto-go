package sntrup761

// The ring arithmetic of "NTRU Prime: round 3" (7 October 2020), section 2, for
// p = 761, q = 4591, w = 286. Everything here works on secrets: no branch,
// index or division depends on a coefficient.

const (
	p = 761
	q = 4591
	w = 286

	q12 = (q - 1) / 2
)

type (
	// small is an element of R with coefficients -1, 0 and 1.
	small [p]int8
	// poly is an element of R/q with coefficients in [-q12, q12].
	poly [p]int16
)

// modq returns the representative of x modulo q in [-q12, q12], for |x| below
// 2^25. The quotient comes from a multiplication that is at most one short, so
// no division instruction sees x.
func modq(x int32) int16 {
	const offset = q * 8192
	u := uint64(int64(x) + offset + q12)
	quotient := u * ((1 << 40) / q) >> 40
	d := int64(u-quotient*q) - q
	d += q & (d >> 63)
	return int16(d - q12)
}

// mod3 returns the representative of x modulo 3 in {-1, 0, 1}, for |x| below
// 2^21.
func mod3(x int32) int8 {
	const offset = 3 << 20
	u := uint64(int64(x) + offset + 1)
	quotient := u * ((1 << 40) / 3) >> 40
	d := int64(u-quotient*3) - 3
	d += 3 & (d >> 63)
	return int8(d - 1)
}

// product returns a*b modulo x^p - x - 1, without reducing the coefficients,
// which stay below 3*p*q12.
func product(a *poly, b *small) (c [2*p - 1]int32) {
	for i := range p {
		bi := int32(b[i])
		row := c[i:][:p]
		for j := range a {
			row[j] += int32(a[j]) * bi
		}
	}
	// x^p = x + 1.
	for i := 2*p - 2; i >= p; i-- {
		c[i-p] += c[i]
		c[i-p+1] += c[i]
	}
	return c
}

// mul sets h = a*b in R/q.
func mul(h, a *poly, b *small) {
	c := product(a, b)
	for i := range h {
		h[i] = modq(c[i])
	}
	clear(c[:])
}

// mul3 sets h = a*b in R/3.
func mul3(h, a, b *small) {
	var wide poly
	for i := range wide {
		wide[i] = int16(a[i])
	}
	c := product(&wide, b)
	for i := range h {
		h[i] = mod3(c[i])
	}
	clear(c[:])
	clear(wide[:])
}

// nonzero returns -1 if x is not zero and 0 if it is.
func nonzero(x int32) int32 { return (x | -x) >> 31 }

// The two inversions are the constant-time greatest common divisor of Bernstein
// and Yang ("Fast constant-time gcd computation and modular inversion", 2019):
// 2p-1 steps on the reversed polynomials, whatever the input.

// inverse3 sets out = 1/in in R/3 and returns 0, or returns a non-zero value if
// in has no inverse.
func inverse3(out, in *small) int32 {
	var f, g, v, r [p + 1]int8
	f[0], f[p-1], f[p] = 1, -1, -1
	for i := range p {
		g[p-1-i] = in[i]
	}
	r[0] = 1
	delta := int32(1)
	for range 2*p - 1 {
		copy(v[1:], v[:p])
		v[0] = 0
		sign := int32(-g[0]) * int32(f[0])
		swap := (-delta >> 31) & nonzero(int32(g[0]))
		delta ^= swap & (delta ^ -delta)
		delta++
		m := int8(swap)
		for i := range f {
			t := m & (f[i] ^ g[i])
			f[i] ^= t
			g[i] ^= t
			t = m & (v[i] ^ r[i])
			v[i] ^= t
			r[i] ^= t
		}
		for i := range f {
			g[i] = mod3(int32(g[i]) + sign*int32(f[i]))
			r[i] = mod3(int32(r[i]) + sign*int32(v[i]))
		}
		copy(g[:p], g[1:])
		g[p] = 0
	}
	for i := range out {
		out[i] = int8(f[0]) * v[p-1-i]
	}
	clear(f[:])
	clear(g[:])
	clear(v[:])
	clear(r[:])
	return nonzero(delta)
}

// inverseThree sets out = 1/(3*in) in R/q. Every non-zero small in has one,
// since R/q is a field.
func inverseThree(out *poly, in *small) {
	var f, g, v, r [p + 1]int16
	f[0], f[p-1], f[p] = 1, -1, -1
	for i := range p {
		g[p-1-i] = int16(in[i])
	}
	r[0] = -(q - 1) / 3 // 1/3
	delta := int32(1)
	for range 2*p - 1 {
		copy(v[1:], v[:p])
		v[0] = 0
		swap := (-delta >> 31) & nonzero(int32(g[0]))
		delta ^= swap & (delta ^ -delta)
		delta++
		m := int16(swap)
		for i := range f {
			t := m & (f[i] ^ g[i])
			f[i] ^= t
			g[i] ^= t
			t = m & (v[i] ^ r[i])
			v[i] ^= t
			r[i] ^= t
		}
		f0, g0 := int32(f[0]), int32(g[0])
		for i := range f {
			g[i] = modq(f0*int32(g[i]) - g0*int32(f[i]))
			r[i] = modq(f0*int32(r[i]) - g0*int32(v[i]))
		}
		copy(g[:p], g[1:])
		g[p] = 0
	}
	// 1/f[0] is f[0]^(q-2); the exponent is public.
	scale, base := int16(1), f[0]
	for e := q - 2; e > 0; e >>= 1 {
		if e&1 != 0 {
			scale = modq(int32(scale) * int32(base))
		}
		base = modq(int32(base) * int32(base))
	}
	for i := range out {
		out[i] = modq(int32(scale) * int32(v[p-1-i]))
	}
	clear(f[:])
	clear(g[:])
	clear(v[:])
	clear(r[:])
}
