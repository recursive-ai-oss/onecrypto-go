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

// poly is a polynomial, or its NTT representation. Coefficients are below q
// except inside ntt and inverseNTT. A negative coefficient -c is held as q - c.
type poly [n]uint32

// Products use Montgomery reduction with R = 2^32: montReduce divides by R. A
// pointwise product of NTT representations therefore carries a factor R^-1,
// which inverseNTT takes out again, so every product goes through it.

const (
	qNegInv = 4236238847 // -q^-1 mod 2^32
	// invScale is R^2/256 mod q: it divides by 256 and cancels the R^-1 of a
	// product.
	invScale = 41978
)

// less is all ones if a < b and zero otherwise, for a and b below 2^31.
func less(a, b uint32) uint32 { return uint32(int32(a-b) >> 31) }

// reduceOnce maps [0, 2q) to [0, q).
func reduceOnce(x uint32) uint32 {
	x -= q
	return x + q&uint32(int32(x)>>31)
}

// reduce maps any x to x mod q. As 2^23 = 2^13 - 1 mod q, the first step
// leaves less than 2q.
func reduce(x uint32) uint32 {
	return reduceOnce(x&(1<<23-1) + (x>>23)*(1<<13-1))
}

// montReduce returns a value equal to x/2^32 mod q and below x/2^32 + q + 1,
// which is below 2q for x below q*2^32.
func montReduce(x uint64) uint32 {
	m := uint32(x) * qNegInv
	return uint32((x + uint64(m)*q) >> 32)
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

// product sets p to the pointwise product, times R^-1, of two NTT
// representations.
func (p *poly) product(a, b *poly) {
	for i := range p {
		p[i] = reduceOnce(montReduce(uint64(a[i]) * uint64(b[i])))
	}
}

// wide holds a sum of pointwise products before its one reduction. A term is at
// most q^2, so a row of the matrix and one more term stay far below q*2^32.
type wide [n]uint64

// mulAdd adds the pointwise product of a and b, whose coefficients are at most
// q, to s.
func (s *wide) mulAdd(a, b *poly) {
	for i := range s {
		s[i] += uint64(a[i]) * uint64(b[i])
	}
}

// reduce sets p to the sum times R^-1.
func (s *wide) reduce(p *poly) {
	for i := range p {
		p[i] = reduceOnce(montReduce(s[i]))
	}
}

// zetas[i] is 1753^BitRev8(i) * 2^32 mod q.
var zetas [n]uint32

func init() {
	// The values are public constants, so division is harmless here.
	var pow [n]uint64
	pow[0] = 1
	for i := 1; i < n; i++ {
		pow[i] = pow[i-1] * 1753 % q
	}
	for i := range zetas {
		zetas[i] = uint32(pow[bits.Reverse8(uint8(i))] << 32 % q)
	}
}

// ntt is Algorithm 41, for coefficients below q. No layer reduces its sums:
// each adds less than 2q to the bound, so all coefficients stay below 17q,
// far within 32 bits, until the reduction at the end.
func (p *poly) ntt() {
	m := 1
	for length := 128; length >= 4; length /= 2 {
		for start := 0; start < n; start += 2 * length {
			z := uint64(zetas[m&(n-1)])
			m++
			lo := p[start : start+length]
			hi := p[start+length : start+2*length]
			hi = hi[:len(lo)]
			for j, x := range lo {
				t := montReduce(z * uint64(hi[j]))
				lo[j] = x + t
				hi[j] = x + 2*q - t
			}
		}
	}
	// The layers of length 2 and 1, four coefficients at a time.
	for i := range n / 4 {
		c := (*[4]uint32)(p[4*i:])
		z := uint64(zetas[n/4+i])
		t0, t1 := montReduce(z*uint64(c[2])), montReduce(z*uint64(c[3]))
		a0, a1 := c[0]+t0, c[1]+t1
		a2, a3 := c[0]+2*q-t0, c[1]+2*q-t1
		t1 = montReduce(uint64(zetas[(n/2+2*i)&(n-1)]) * uint64(a1))
		t3 := montReduce(uint64(zetas[(n/2+2*i+1)&(n-1)]) * uint64(a3))
		c[0], c[1] = reduce(a0+t1), reduce(a0+2*q-t1)
		c[2], c[3] = reduce(a2+t3), reduce(a2+2*q-t3)
	}
}

// inverseNTT is Algorithm 42 for a product or a sum of products, with
// coefficients below q; it cancels their factor R^-1. Sums are not reduced: the
// layer of length l takes coefficients below l*q and leaves them below 2*l*q,
// at most 256q < 2^32 after the last. Adding l*q keeps each difference from
// going negative.
func (p *poly) inverseNTT() {
	// The layers of length 1 and 2, four coefficients at a time.
	for i := range n / 4 {
		c := (*[4]uint32)(p[4*i:])
		z0 := uint64(q - zetas[(n-1-2*i)&(n-1)])
		z1 := uint64(q - zetas[(n-2-2*i)&(n-1)])
		z := uint64(q - zetas[(n/2-1-i)&(n-1)])
		a0, a1 := c[0]+c[1], montReduce(z0*uint64(c[0]+q-c[1]))
		a2, a3 := c[2]+c[3], montReduce(z1*uint64(c[2]+q-c[3]))
		c[0], c[2] = a0+a2, montReduce(z*uint64(a0+2*q-a2))
		c[1], c[3] = a1+a3, montReduce(z*uint64(a1+2*q-a3))
	}
	m := n / 4
	for length := 4; length < n/2; length *= 2 {
		bound := uint32(length) * q
		for start := 0; start < n; start += 2 * length {
			m--
			z := uint64(q - zetas[m&(n-1)])
			lo := p[start : start+length]
			hi := p[start+length : start+2*length]
			hi = hi[:len(lo)]
			for j, x := range lo {
				y := hi[j]
				lo[j] = x + y
				hi[j] = montReduce(z * uint64(x+bound-y))
			}
		}
	}
	// The last layer, with the division by 256 folded in.
	z := uint64(reduceOnce(montReduce(uint64(q-zetas[1]) * invScale)))
	lo, hi := (*[n / 2]uint32)(p[:n/2]), (*[n / 2]uint32)(p[n/2:])
	for j := range lo {
		x, y := lo[j], hi[j]
		lo[j] = reduceOnce(montReduce(invScale * uint64(x+y)))
		hi[j] = reduceOnce(montReduce(z * uint64(x+n/2*q-y)))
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

// differ is 1 if a and b are not the same and 0 if they are.
func differ(a, b uint32) uint32 {
	x := a ^ b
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
