package camellia

// The S-box SBOX1 of RFC 3713 2.4.1 is computed, not looked up, so that no
// memory address depends on the data.
//
// SBOX1 is affine-equivalent to inversion in GF(2^8), and therefore to the
// S-box of AES: SBOX1[x] = G(AES[H x ^ c]) ^ d for linear maps G and H. The
// circuit below is the one for the AES S-box of J. Boyar and R. Peralta, "A
// depth-16 circuit for the AES S-box" (2011, https://eprint.iacr.org/2011/332),
// with its nonlinear middle kept and its two linear layers solved for anew so
// that they take in H and G. The tests compare all 256 values with the table in
// the RFC.

// sboxCircuit applies SBOX1 bitsliced: x0 holds bit 0 of each input, x7 bit 7,
// and the results likewise. Every bit position is computed independently of the
// others, so the caller chooses what the positions mean.
func sboxCircuit(x0, x1, x2, x3, x4, x5, x6, x7 uint64) (o0, o1, o2, o3, o4, o5, o6, o7 uint64) {
	a0 := x0 ^ x1
	a1 := x3 ^ x6
	a2 := x2 ^ x3
	a3 := x1 ^ x4
	a4 := a0 ^ a1
	a5 := x0 ^ x7
	a6 := a2 ^ a3
	a7 := a1 ^ a5
	a8 := a3 ^ a7
	a9 := x5 ^ a8
	a10 := a6 ^ a9
	a11 := a4 ^ a10
	a12 := x2 ^ a8
	a13 := a0 ^ a12
	a14 := x1 ^ a12
	a15 := a5 ^ a14
	a16 := a3 ^ a14
	a17 := a4 ^ a13
	a18 := a8 ^ a15
	a19 := a6 ^ a13
	a20 := a11 ^ a19

	y1 := a10
	y2 := ^a8
	y3 := a5
	y4 := a15
	y5 := ^a7
	y6 := a11
	y7 := ^a9
	y8 := ^a1
	y9 := ^a18
	y10 := a4
	y11 := ^a17
	y12 := a14
	y13 := a3
	y14 := a16
	y15 := a19
	y16 := ^a6
	y17 := ^a13
	y18 := x5
	y19 := ^a0
	y20 := x4
	y21 := ^a2
	w := a20

	t2 := y12 & y15
	t3 := y3 & y6
	t4 := t3 ^ t2
	t5 := y4 & w
	t6 := t5 ^ t2
	t7 := y13 & y16
	t8 := y5 & y1
	t9 := t8 ^ t7
	t10 := y2 & y7
	t11 := t10 ^ t7
	t12 := y9 & y11
	t13 := y14 & y17
	t14 := t13 ^ t12
	t15 := y8 & y10
	t16 := t15 ^ t12
	t17 := t4 ^ t14
	t18 := t6 ^ t16
	t19 := t9 ^ t14
	t20 := t11 ^ t16
	t21 := t17 ^ y20
	t22 := t18 ^ y19
	t23 := t19 ^ y21
	t24 := t20 ^ y18
	t25 := t21 ^ t22
	t26 := t21 & t23
	t27 := t24 ^ t26
	t28 := t25 & t27
	t29 := t28 ^ t22
	t30 := t23 ^ t24
	t31 := t22 ^ t26
	t32 := t31 & t30
	t33 := t32 ^ t24
	t34 := t23 ^ t33
	t35 := t27 ^ t33
	t36 := t24 & t35
	t37 := t36 ^ t34
	t38 := t27 ^ t36
	t39 := t29 & t38
	t40 := t25 ^ t39
	t41 := t40 ^ t37
	t42 := t29 ^ t33
	t43 := t29 ^ t40
	t44 := t33 ^ t37
	t45 := t42 ^ t41
	z0 := t44 & y15
	z1 := t37 & y6
	z2 := t33 & w
	z3 := t43 & y16
	z4 := t40 & y1
	z5 := t29 & y7
	z6 := t42 & y11
	z7 := t45 & y17
	z8 := t41 & y10
	z9 := t44 & y12
	z10 := t37 & y3
	z11 := t33 & y4
	z12 := t43 & y13
	z13 := t40 & y5
	z14 := t29 & y2
	z15 := t42 & y9
	z16 := t45 & y14
	z17 := t41 & y8

	b0 := z9 ^ z15
	b1 := z17 ^ b0
	b2 := z13 ^ z14
	b3 := z3 ^ z6
	b4 := z2 ^ z8
	b5 := b1 ^ b2
	b6 := z10 ^ b5
	b7 := z16 ^ b0
	b8 := z1 ^ b4
	b9 := z4 ^ b3
	b10 := z10 ^ b7
	b11 := z14 ^ z15
	b12 := z12 ^ b11
	b13 := z17 ^ b12
	b14 := b2 ^ b7
	b15 := b3 ^ b6
	b16 := b8 ^ b9
	b17 := z11 ^ b1
	b18 := z7 ^ b13
	b19 := z8 ^ b15
	b20 := z0 ^ z6
	b21 := b4 ^ b20
	b22 := b10 ^ b16
	b23 := z7 ^ b9
	b24 := z11 ^ b14
	b25 := z5 ^ b19
	b26 := b8 ^ b18

	return b26, ^b17, ^b25, ^b24, b22, ^b23, ^b6, b21
}

// lanes marks the lowest bit of each byte.
const lanes = 0x0101010101010101

// sbox1 applies SBOX1 to each of the eight bytes of x.
func sbox1(x uint64) uint64 {
	y0, y1, y2, y3, y4, y5, y6, y7 := sboxCircuit(x, x>>1, x>>2, x>>3, x>>4, x>>5, x>>6, x>>7)
	return y0&lanes | y1&lanes<<1 | y2&lanes<<2 | y3&lanes<<3 |
		y4&lanes<<4 | y5&lanes<<5 | y6&lanes<<6 | y7&lanes<<7
}
