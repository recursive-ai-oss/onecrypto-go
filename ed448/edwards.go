package ed448

import (
	"crypto/sha3"
	"crypto/subtle"
	"slices"
	"sync"

	"recursiveai.org/go/onecrypto/internal/field448"
	"recursiveai.org/go/onecrypto/internal/mont"
)

// edwards448 is x^2 + y^2 = 1 + d x^2 y^2 with d = -39081 (RFC 7748 4.2).
var dNegated = field448.Element{39081}

// order is L, the prime order of the base point (RFC 8032 5.2).
var order = sync.OnceValue(func() *mont.Modulus {
	return mont.New("3fffffffffffffffffffffffffffffffffffffffffffffffffffffff7cca23e9c44edb49aed63690216cc2728dc58f552378c292ab5844f3")
})

// basePoint is the encoding of B (RFC 8032 5.2).
var basePoint = [PublicKeySize]byte{
	0x14, 0xfa, 0x30, 0xf2, 0x5b, 0x79, 0x08, 0x98, 0xad, 0xc8, 0xd7, 0x4e, 0x2c, 0x13, 0xbd, 0xfd,
	0xc4, 0x39, 0x7c, 0xe6, 0x1c, 0xff, 0xd3, 0x3a, 0xd7, 0xc2, 0xa0, 0x05, 0x1e, 0x9c, 0x78, 0x87,
	0x40, 0x98, 0xa3, 0x6c, 0x73, 0x73, 0xea, 0x4b, 0x62, 0xc7, 0xc9, 0x56, 0x37, 0x20, 0x76, 0x88,
	0x24, 0xbc, 0xb6, 0x6e, 0x71, 0x46, 0x3f, 0x69, 0x00,
}

// point is (x, y) = (X/Z, Y/Z).
type point struct{ x, y, z field448.Element }

func identity() point {
	return point{y: field448.Element{1}, z: field448.Element{1}}
}

// add sets v = p + q with the formulas of RFC 8032 5.2.4, which are complete:
// they hold for every pair of points, so nothing branches on the inputs.
func (v *point) add(p, q *point) *point {
	var a, b, c, d, e, f, g, h, s, t field448.Element
	a.Multiply(&p.z, &q.z)
	b.Square(&a)
	c.Multiply(&p.x, &q.x)
	d.Multiply(&p.y, &q.y)
	e.Multiply(&c, &d)
	e.Multiply(&e, &dNegated) // -d*C*D, so F and G swap their signs
	f.Add(&b, &e)
	g.Subtract(&b, &e)
	s.Add(&p.x, &p.y)
	t.Add(&q.x, &q.y)
	h.Multiply(&s, &t)
	h.Subtract(&h, &c)
	h.Subtract(&h, &d)
	t.Multiply(&a, &f)
	v.x.Multiply(&t, &h)
	s.Subtract(&d, &c)
	t.Multiply(&a, &g)
	v.y.Multiply(&t, &s)
	v.z.Multiply(&f, &g)
	return v
}

// double sets v = 2p (RFC 8032 5.2.4).
func (v *point) double(p *point) *point {
	var b, c, d, e, h, j, t field448.Element
	b.Add(&p.x, &p.y)
	b.Square(&b)
	c.Square(&p.x)
	d.Square(&p.y)
	e.Add(&c, &d)
	h.Square(&p.z)
	j.Subtract(&e, &h)
	j.Subtract(&j, &h)
	t.Subtract(&b, &e)
	v.x.Multiply(&t, &j)
	t.Subtract(&c, &d)
	v.y.Multiply(&e, &t)
	v.z.Multiply(&e, &j)
	return v
}

func (v *point) negate(p *point) *point {
	v.x.Negate(&p.x)
	v.y, v.z = p.y, p.z
	return v
}

func (v *point) isIdentity() bool {
	return v.x.IsZero()&v.y.Equal(&v.z) == 1
}

// hasSmallOrder reports whether the order of v divides the cofactor 4.
func (v *point) hasSmallOrder() bool {
	var t point
	t.double(v)
	return t.double(&t).isIdentity()
}

// encode is RFC 8032 5.2.2.
func (v *point) encode() []byte {
	var inv, x, y field448.Element
	inv.Invert(&v.z)
	x.Multiply(&v.x, &inv)
	y.Multiply(&v.y, &inv)
	out := make([]byte, PublicKeySize)
	b := y.Bytes()
	copy(out, b[:])
	out[56] = byte(x.IsOdd()) << 7
	return out
}

// decode is RFC 8032 5.2.3. It rejects every non-canonical encoding. Encoded
// points are public, so it may branch on them.
func (v *point) decode(b []byte) bool {
	if len(b) != PublicKeySize || b[56]&0x7f != 0 {
		return false
	}
	var y field448.Element
	if y.SetBytes(b[:56]) != 1 {
		return false
	}
	var one, yy, u, w, t, x field448.Element
	one.SetOne()
	yy.Square(&y)
	u.Subtract(&yy, &one) // y^2 - 1
	w.Multiply(&yy, &dNegated)
	w.Add(&w, &one)
	w.Negate(&w) // d y^2 - 1
	// x = u^3 w (u^5 w^3)^((p-3)/4)
	var u2, u3, u3w, u5w3 field448.Element
	u2.Square(&u)
	u3.Multiply(&u2, &u)
	u3w.Multiply(&u3, &w)
	t.Multiply(&u2, &w)
	t.Multiply(&t, &w)
	t.Multiply(&t, &w) // u^2 w^3
	u5w3.Multiply(&u3, &t)
	t.PowP34(&u5w3)
	x.Multiply(&u3w, &t)
	t.Square(&x)
	t.Multiply(&t, &w)
	if t.Equal(&u) != 1 {
		return false
	}
	sign := int(b[56] >> 7)
	if x.IsZero() == 1 && sign == 1 {
		return false
	}
	if x.IsOdd() != sign {
		x.Negate(&x)
	}
	v.x, v.y, v.z = x, y, one
	return true
}

// table holds 0P to 15P.
type table [16]point

func (t *table) init(p *point) {
	t[0] = identity()
	for i := 1; i < len(t); i++ {
		t[i].add(&t[i-1], p)
	}
}

// selectInto sets v = t[n], reading every entry so that the memory accessed
// does not depend on n.
func (t *table) selectInto(v *point, n byte) {
	for i := range t {
		c := subtle.ConstantTimeByteEq(byte(i), n)
		v.x.Select(&t[i].x, &v.x, c)
		v.y.Select(&t[i].y, &v.y, c)
		v.z.Select(&t[i].z, &v.z, c)
	}
}

// baseTables holds, for each byte i of a scalar, the multiples of 256^i B.
var baseTables = sync.OnceValue(func() *[56]table {
	var p point
	if !p.decode(basePoint[:]) {
		panic("ed448: bad base point")
	}
	t := new([56]table)
	for i := range t {
		t[i].init(&p)
		for range 8 {
			p.double(&p)
		}
	}
	return t
})

// scalarBaseMult sets v = sB for a little-endian scalar of 56 bytes, in
// constant time.
func (v *point) scalarBaseMult(s []byte) *point {
	t := baseTables()
	_ = s[55]
	var q point
	*v = identity()
	for i := range t {
		t[i].selectInto(&q, s[i]>>4)
		v.add(v, &q)
	}
	for range 4 {
		v.double(v)
	}
	for i := range t {
		t[i].selectInto(&q, s[i]&15)
		v.add(v, &q)
	}
	return v
}

// varTimeMult sets v = sP for a little-endian scalar. Its time depends on the
// scalar: for public values only.
func (v *point) varTimeMult(s []byte, p *point) *point {
	var t table
	t.init(p)
	r := identity()
	for i := len(s) - 1; i >= 0; i-- {
		for _, n := range [2]byte{s[i] >> 4, s[i] & 15} {
			for range 4 {
				r.double(&r)
			}
			if n != 0 {
				r.add(&r, &t[n])
			}
		}
	}
	*v = r
	return v
}

// scalar is a number modulo L.
type scalar = mont.Element

// reduceScalar returns the little-endian number b modulo L.
func reduceScalar(b []byte) scalar {
	be := slices.Clone(b)
	slices.Reverse(be)
	var s scalar
	order().Reduce(&s, be)
	clear(be)
	return s
}

// scalarBytes returns s as 56 little-endian bytes.
func scalarBytes(s *scalar) []byte {
	b := order().Bytes(s)
	slices.Reverse(b)
	return b
}

// hash is SHAKE256(dom4(F, C) || parts, 114) (RFC 8032 5.2).
func hash(prehashed bool, context string, parts ...[]byte) []byte {
	h := sha3.NewSHAKE256()
	flag := byte(0)
	if prehashed {
		flag = 1
	}
	h.Write([]byte("SigEd448"))
	h.Write([]byte{flag, byte(len(context))})
	h.Write([]byte(context))
	for _, p := range parts {
		h.Write(p)
	}
	out := make([]byte, 114)
	h.Read(out)
	return out
}

// expand derives the secret scalar and the nonce prefix of a seed
// (RFC 8032 5.2.5).
func expand(seed []byte) (s, prefix []byte) {
	h := sha3.SumSHAKE256(seed, 114)
	s, prefix = h[:57], h[57:]
	s[0] &= 0xfc
	s[55] |= 0x80
	s[56] = 0
	return s[:56], prefix
}

func publicKey(seed []byte) []byte {
	s, prefix := expand(seed)
	var a point
	a.scalarBaseMult(s)
	clear(s)
	clear(prefix)
	return a.encode()
}

func sign(seed, message []byte, prehashed bool, context string) []byte {
	s, prefix := expand(seed)
	var a, rb point
	// The public key is derived again rather than read from the private key: a
	// wrong one there would let two signatures give away the secret scalar.
	pub := a.scalarBaseMult(s).encode()
	r := reduceScalar(hash(prehashed, context, prefix, message))
	rBytes := scalarBytes(&r)
	encodedR := rb.scalarBaseMult(rBytes).encode()
	k := reduceScalar(hash(prehashed, context, encodedR, pub, message))

	// S = r + k*s mod L
	l := order()
	sm := reduceScalar(s)
	var sum scalar
	l.ToMont(&sum, &k)
	l.Mul(&sum, &sum, &sm)
	l.Add(&sum, &sum, &r)

	signature := make([]byte, SignatureSize)
	copy(signature, encodedR)
	copy(signature[57:], scalarBytes(&sum))
	clear(s)
	clear(prefix)
	clear(rBytes)
	return signature
}

// verify is RFC 8032 5.2.7, in the form without the cofactor. Everything here
// is public.
func verify(pub, message, signature []byte, prehashed bool, context string) bool {
	if len(signature) != SignatureSize || signature[113] != 0 {
		return false
	}
	var a point
	if !a.decode(pub) || a.hasSmallOrder() {
		return false
	}
	s := signature[57:113]
	be := slices.Clone(s)
	slices.Reverse(be)
	var sc scalar
	if order().SetBytes(&sc, be) != 1 {
		return false
	}
	k := reduceScalar(hash(prehashed, context, signature[:57], pub, message))

	// R' = sB - kA must encode to R, which also refuses any other encoding of
	// the same point.
	var sb, ka, r point
	sb.scalarBaseMult(s)
	ka.varTimeMult(scalarBytes(&k), a.negate(&a))
	r.add(&sb, &ka)
	return subtle.ConstantTimeCompare(r.encode(), signature[:57]) == 1
}
