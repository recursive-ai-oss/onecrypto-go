package camellia

// The S-box SBOX1 of RFC 3713 2.4.1 is computed, not looked up, so that no
// memory address depends on the data. SBOX1 is affine-equivalent to inversion
// in GF(2^8):
//
//	SBOX1[x] = N(inv(M x ^ a)) ^ b
//
// with M and N linear over GF(2). Inversion is done in the tower of fields
// GF(2^2) = GF(2)[u]/(u^2+u+1), GF(2^4) = GF(2^2)[v]/(v^2+v+u) and
// GF(2^8) = GF(2^4)[w]/(w^2+w+0b1000). The maps M and N and the constants
// were solved for from the table in the RFC; the tests compare all 256 values
// with it.
//
// The computation is bitsliced over the eight bytes of a 64-bit word: plane i
// holds bit i of every byte, at the bottom of its byte.

const lanes = 0x0101010101010101

// sbox1 applies SBOX1 to each byte of x.
func sbox1(x uint64) uint64 {
	x0, x1, x2, x3 := x&lanes, x>>1&lanes, x>>2&lanes, x>>3&lanes
	x4, x5, x6, x7 := x>>4&lanes, x>>5&lanes, x>>6&lanes, x>>7&lanes

	t0 := x0 ^ x1 ^ lanes
	t1 := x4
	t2 := x2 ^ x3 ^ lanes
	t3 := x2 ^ x3 ^ x5 ^ lanes
	t4 := x6 ^ lanes
	t5 := x1 ^ x5 ^ x6 ^ x7
	t6 := x3 ^ x4 ^ x7 ^ lanes
	t7 := x5 ^ x6 ^ x7

	r0, r1, r2, r3, r4, r5, r6, r7 := inverse(t0, t1, t2, t3, t4, t5, t6, t7)

	y0 := r0 ^ r3 ^ r4 ^ r5 ^ r7
	y1 := r1 ^ r2 ^ r3 ^ r5 ^ lanes
	y2 := r2 ^ r4 ^ lanes
	y3 := r1 ^ r3 ^ r4 ^ r6 ^ r7 ^ lanes
	y4 := r0 ^ r1 ^ r3 ^ r5 ^ r7
	y5 := r0 ^ r1 ^ r2 ^ r5 ^ r7 ^ lanes
	y6 := r0 ^ r2 ^ r3 ^ r5 ^ r6 ^ r7 ^ lanes
	y7 := r0 ^ r1 ^ r2 ^ r3 ^ r4 ^ r5

	return y0 | y1<<1 | y2<<2 | y3<<3 | y4<<4 | y5<<5 | y6<<6 | y7<<7
}

// inverse inverts in GF(2^8), with 0 mapped to 0.
func inverse(a0, a1, a2, a3, a4, a5, a6, a7 uint64) (r0, r1, r2, r3, r4, r5, r6, r7 uint64) {
	// The element is h w + l with h and l in GF(2^4). Its inverse is
	// (h e) w + (h+l) e, where e inverts the norm h^2 lambda + h l + l^2.
	s0, s1, s2, s3 := square4(a4, a5, a6, a7)
	s0, s1, s2, s3 = lambda4(s0, s1, s2, s3)
	p0, p1, p2, p3 := mul4(a4, a5, a6, a7, a0, a1, a2, a3)
	q0, q1, q2, q3 := square4(a0, a1, a2, a3)
	e0, e1, e2, e3 := inverse4(s0^p0^q0, s1^p1^q1, s2^p2^q2, s3^p3^q3)
	r4, r5, r6, r7 = mul4(a4, a5, a6, a7, e0, e1, e2, e3)
	r0, r1, r2, r3 = mul4(a0^a4, a1^a5, a2^a6, a3^a7, e0, e1, e2, e3)
	return
}

func lambda4(a0, a1, a2, a3 uint64) (r0, r1, r2, r3 uint64) {
	return a2 ^ a3,
		a2,
		a1 ^ a3,
		a0 ^ a1 ^ a2 ^ a3
}

func mul2(a0, a1, b0, b1 uint64) (r0, r1 uint64) {
	l, h, m := a0&b0, a1&b1, (a0^a1)&(b0^b1)
	return l ^ h, m ^ l
}

// scale2 multiplies by u.
func scale2(a0, a1 uint64) (r0, r1 uint64) { return a1, a0 ^ a1 }

// square2 squares in GF(2^2), which there is also inversion.
func square2(a0, a1 uint64) (r0, r1 uint64) { return a0 ^ a1, a1 }

func mul4(a0, a1, a2, a3, b0, b1, b2, b3 uint64) (r0, r1, r2, r3 uint64) {
	l0, l1 := mul2(a0, a1, b0, b1)
	h0, h1 := mul2(a2, a3, b2, b3)
	m0, m1 := mul2(a0^a2, a1^a3, b0^b2, b1^b3)
	h0, h1 = scale2(h0, h1)
	return l0 ^ h0, l1 ^ h1, m0 ^ l0, m1 ^ l1
}

func square4(a0, a1, a2, a3 uint64) (r0, r1, r2, r3 uint64) {
	return mul4(a0, a1, a2, a3, a0, a1, a2, a3)
}

func inverse4(a0, a1, a2, a3 uint64) (r0, r1, r2, r3 uint64) {
	s0, s1 := square2(a2, a3)
	s0, s1 = scale2(s0, s1)
	p0, p1 := mul2(a2, a3, a0, a1)
	q0, q1 := square2(a0, a1)
	e0, e1 := square2(s0^p0^q0, s1^p1^q1)
	r2, r3 = mul2(a2, a3, e0, e1)
	r0, r1 = mul2(a0^a2, a1^a3, e0, e1)
	return
}
