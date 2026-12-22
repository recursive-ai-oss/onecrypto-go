package mldsa

// Arithmetic in Z_q, the NTT of FIPS 204 and the rounding functions of its
// section 7.4. Most values here are secret, so nothing branches on, indexes by
// or divides by a coefficient: reductions and roundings are multiplications,
// shifts and masked corrections.

import "math/bits"

const (
	n = 256
	q = 8380417
	d = 13 // bits dropped from t
)

// poly is a polynomial, or its NTT representation, with coefficients below q.
// A negative coefficient -c is held as q - c.
type poly [n]uint32

// barrett is floor(2^46 / q).
const barrett = (1 << 46) / q

// less is all ones if a < b and zero otherwise, for a and b below 2^31.
func less(a, b uint32) uint32 { return uint32(int32(a-b) >> 31) }

// reduceOnce maps [0, 2q) to [0, q).
func reduceOnce(x uint32) uint32 {
	x -= q
	return x + q&uint32(int32(x)>>31)
}

// mul returns a*b mod q for a and b below q. The estimated quotient is at most
// two short, which the two corrections put right.
func mul(a, b uint32) uint32 {
	x := uint64(a) * uint64(b)
	t := ((x >> 22) * barrett) >> 24
	r := uint32(x - t*q)
	r -= 2 * q
	r += 2 * q & uint32(int32(r)>>31)
	return reduceOnce(r)
}

func add(a, b uint32) uint32 { return reduceOnce(a + b) }
func sub(a, b uint32) uint32 { return reduceOnce(a + q - b) }

func (p *poly) add(a *poly) {
	for i := range p {
		p[i] = add(p[i], a[i])
	}
}

func (p *poly) sub(a *poly) {
	for i := range p {
		p[i] = sub(p[i], a[i])
	}
}

// mulAdd adds the pointwise product of two NTT representations to p.
func (p *poly) mulAdd(a, b *poly) {
	for i := range p {
		p[i] = add(p[i], mul(a[i], b[i]))
	}
}

// product sets p to the pointwise product of two NTT representations.
func (p *poly) product(a, b *poly) {
	for i := range p {
		p[i] = mul(a[i], b[i])
	}
}

// zetas[i] is 1753^BitRev8(i) mod q.
var zetas [n]uint32

func init() {
	var pow [n]uint32
	pow[0] = 1
	for i := 1; i < n; i++ {
		pow[i] = mul(pow[i-1], 1753)
	}
	for i := range zetas {
		zetas[i] = pow[bits.Reverse8(uint8(i))]
	}
}

// ntt is Algorithm 41.
func (p *poly) ntt() {
	m := 0
	for length := 128; length >= 1; length /= 2 {
		for start := 0; start < n; start += 2 * length {
			m++
			z := zetas[m]
			for j := start; j < start+length; j++ {
				t := mul(z, p[j+length])
				p[j+length] = sub(p[j], t)
				p[j] = add(p[j], t)
			}
		}
	}
}

// inverseNTT is Algorithm 42; 8347681 is 256^-1 mod q.
func (p *poly) inverseNTT() {
	m := n
	for length := 1; length < n; length *= 2 {
		for start := 0; start < n; start += 2 * length {
			m--
			z := q - zetas[m]
			for j := start; j < start+length; j++ {
				t := p[j]
				p[j] = add(t, p[j+length])
				p[j+length] = mul(z, sub(t, p[j+length]))
			}
		}
	}
	for j := range p {
		p[j] = mul(p[j], 8347681)
	}
}

// power2Round is Algorithm 35: r = r1*2^d + r0 with r0 in (-2^12, 2^12].
func power2Round(r uint32) (r1, r0 uint32) {
	r1 = (r + 1<<(d-1) - 1) >> d
	return r1, sub(r, r1<<d)
}

// rounding holds what Decompose needs for one gamma2.
type rounding struct {
	gamma2  uint32
	m       uint32 // (q-1)/(2*gamma2), the number of values of r1
	inverse uint64 // floor(2^40 / (2*gamma2))
}

func newRounding(m uint32) rounding {
	gamma2 := (q - 1) / m / 2
	return rounding{gamma2, m, (1 << 40) / uint64(2*gamma2)}
}

// decompose is Algorithm 36: r = r1*2*gamma2 + r0 with r0 in (-gamma2, gamma2],
// except at the top of the range, where r1 wraps to 0.
func (g rounding) decompose(r uint32) (r1, r0 uint32) {
	// r1 = floor(x / (2*gamma2)); the estimate is at most one short.
	x := r + g.gamma2 - 1
	r1 = uint32((uint64(x) * g.inverse) >> 40)
	r1 += 1 + less(x-r1*2*g.gamma2, 2*g.gamma2)
	r0 = sub(r, r1*2*g.gamma2) // r1*2*gamma2 <= q-1
	wrap := ^less(r1, g.m)
	return r1 &^ wrap, sub(r0, wrap&1)
}

func (g rounding) highBits(r uint32) uint32 {
	r1, _ := g.decompose(r)
	return r1
}

// makeHint is Algorithm 39: 1 if adding z to r changes its high bits.
func (g rounding) makeHint(z, r uint32) uint32 {
	x := g.highBits(r) ^ g.highBits(add(r, z))
	return (x | -x) >> 31
}

// useHint is Algorithm 40. Its inputs are public.
func (g rounding) useHint(h, r uint32) uint32 {
	r1, r0 := g.decompose(r)
	switch {
	case h == 0:
		return r1
	case r0 > 0 && r0 <= q/2:
		return (r1 + 1) % g.m
	}
	return (r1 + g.m - 1) % g.m
}

// magnitude is |x mod+- q|.
func magnitude(x uint32) uint32 {
	neg := less(q/2, x)
	return x&^neg | (q-x)&neg
}

// reaches is all ones if some coefficient of p has magnitude bound or more. It
// looks at all of them.
func reaches(p *poly, bound uint32) uint32 {
	var out uint32
	for _, x := range p {
		out |= ^less(magnitude(x), bound)
	}
	return out
}
