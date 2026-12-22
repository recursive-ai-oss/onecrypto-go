// Package weierstrass is arithmetic, ECDH and ECDSA on prime-order curves
// y^2 = x^3 + ax + b, for any a, on curves of 256, 384 and 512 bits.
//
// Everything that touches a private scalar runs in constant time.
package weierstrass

import (
	"crypto/hmac"
	"crypto/subtle"
	"hash"

	"recursiveai.org/go/onecrypto/internal/mont"
)

// Curve holds the domain parameters. The order of the group is prime (cofactor
// one) and as long as the field.
type Curve struct {
	p, n     *mont.Modulus
	a, b, b3 mont.Element // Montgomery form
	g        Point
}

// Point is the projective point (X/Z, Y/Z), in Montgomery form. The point at
// infinity is (0, 1, 0).
type Point struct{ x, y, z mont.Element }

// New returns a curve from big-endian hexadecimal parameters. It panics on
// bad ones, as it is meant for constants.
func New(p, a, b, gx, gy, n string) *Curve {
	c := &Curve{p: mont.New(p), n: mont.New(n)}
	element := func(s string) (z mont.Element) {
		v := mont.New(p)
		v.Reduce(&z, decodeHex(s))
		v.ToMont(&z, &z)
		return z
	}
	c.a, c.b = element(a), element(b)
	c.p.Add(&c.b3, &c.b, &c.b)
	c.p.Add(&c.b3, &c.b3, &c.b)
	c.g = Point{element(gx), element(gy), c.p.One()}
	return c
}

func decodeHex(s string) []byte {
	out := make([]byte, len(s)/2)
	for i := range len(s) {
		d := s[i] | 0x20
		if d >= 'a' {
			d -= 'a' - 10
		} else {
			d -= '0'
		}
		out[i/2] = out[i/2]<<4 | d
	}
	return out
}

// Size is the length in bytes of a coordinate and of a scalar.
func (c *Curve) Size() int { return c.p.Size() }

func (c *Curve) infinity() Point { return Point{y: c.p.One()} }

// add sets v = p + q with the complete formulas of Renes, Costello and Batina
// (EUROCRYPT 2016, algorithm 1), which hold for every pair of points on a curve
// of odd order, so doubling and infinity need no branch.
func (c *Curve) add(v, p, q *Point) {
	f := c.p
	var t0, t1, t2, t3, t4, t5, x3, y3, z3 mont.Element
	f.Mul(&t0, &p.x, &q.x)
	f.Mul(&t1, &p.y, &q.y)
	f.Mul(&t2, &p.z, &q.z)
	f.Add(&t3, &p.x, &p.y)
	f.Add(&t4, &q.x, &q.y)
	f.Mul(&t3, &t3, &t4)
	f.Add(&t4, &t0, &t1)
	f.Sub(&t3, &t3, &t4)
	f.Add(&t4, &p.x, &p.z)
	f.Add(&t5, &q.x, &q.z)
	f.Mul(&t4, &t4, &t5)
	f.Add(&t5, &t0, &t2)
	f.Sub(&t4, &t4, &t5)
	f.Add(&t5, &p.y, &p.z)
	f.Add(&x3, &q.y, &q.z)
	f.Mul(&t5, &t5, &x3)
	f.Add(&x3, &t1, &t2)
	f.Sub(&t5, &t5, &x3)
	f.Mul(&z3, &c.a, &t4)
	f.Mul(&x3, &c.b3, &t2)
	f.Add(&z3, &x3, &z3)
	f.Sub(&x3, &t1, &z3)
	f.Add(&z3, &t1, &z3)
	f.Mul(&y3, &x3, &z3)
	f.Add(&t1, &t0, &t0)
	f.Add(&t1, &t1, &t0)
	f.Mul(&t2, &c.a, &t2)
	f.Mul(&t4, &c.b3, &t4)
	f.Add(&t1, &t1, &t2)
	f.Sub(&t2, &t0, &t2)
	f.Mul(&t2, &c.a, &t2)
	f.Add(&t4, &t4, &t2)
	f.Mul(&t0, &t1, &t4)
	f.Add(&y3, &y3, &t0)
	f.Mul(&t0, &t5, &t4)
	f.Mul(&x3, &t3, &x3)
	f.Sub(&x3, &x3, &t0)
	f.Mul(&t0, &t3, &t1)
	f.Mul(&z3, &t5, &z3)
	f.Add(&z3, &z3, &t0)
	v.x, v.y, v.z = x3, y3, z3
}

// ScalarMult returns kP for a big-endian scalar, in constant time for a given
// length of k.
func (c *Curve) ScalarMult(p *Point, k []byte) Point {
	var table [16]Point
	table[0] = c.infinity()
	for i := 1; i < len(table); i++ {
		c.add(&table[i], &table[i-1], p)
	}
	r, t := c.infinity(), Point{}
	for _, b := range k {
		for _, nibble := range [2]byte{b >> 4, b & 15} {
			for range 4 {
				c.add(&r, &r, &r)
			}
			for i := range table {
				cond := subtle.ConstantTimeByteEq(byte(i), nibble)
				mont.Select(&t.x, cond, &table[i].x, &t.x)
				mont.Select(&t.y, cond, &table[i].y, &t.y)
				mont.Select(&t.z, cond, &table[i].z, &t.z)
			}
			c.add(&r, &r, &t)
		}
	}
	return r
}

// BaseMult returns kG.
func (c *Curve) BaseMult(k []byte) Point { return c.ScalarMult(&c.g, k) }

// affine returns the coordinates of p, not in Montgomery form, and false for
// the point at infinity.
func (c *Curve) affine(p *Point) (x, y mont.Element, ok bool) {
	var inv mont.Element
	c.p.Invert(&inv, &p.z)
	c.p.Mul(&x, &p.x, &inv)
	c.p.Mul(&y, &p.y, &inv)
	c.p.FromMont(&x, &x)
	c.p.FromMont(&y, &y)
	return x, y, mont.IsZero(&p.z) == 0
}

// Decode reads an uncompressed point (SEC 1 2.3.4). It refuses coordinates not
// below p, points not on the curve and every other form, that of the point at
// infinity included. Points are public, so it may branch on them.
func (c *Curve) Decode(b []byte) (Point, bool) {
	size := c.Size()
	if len(b) != 1+2*size || b[0] != 4 {
		return Point{}, false
	}
	f := c.p
	var x, y mont.Element
	if f.SetBytes(&x, b[1:1+size])&f.SetBytes(&y, b[1+size:]) != 1 {
		return Point{}, false
	}
	f.ToMont(&x, &x)
	f.ToMont(&y, &y)
	var left, right mont.Element
	f.Mul(&left, &y, &y)
	f.Mul(&right, &x, &x)
	f.Add(&right, &right, &c.a)
	f.Mul(&right, &right, &x)
	f.Add(&right, &right, &c.b)
	if mont.Equal(&left, &right) != 1 {
		return Point{}, false
	}
	return Point{x, y, f.One()}, true
}

// Encode returns p in uncompressed form, and false for the point at infinity.
func (c *Curve) Encode(p *Point) ([]byte, bool) {
	x, y, ok := c.affine(p)
	out := append([]byte{4}, c.p.Bytes(&x)...)
	return append(out, c.p.Bytes(&y)...), ok
}

// SharedX returns the x-coordinate of kP, and false if the product is the point
// at infinity, which a scalar below the order and a point on the curve cannot
// give.
func (c *Curve) SharedX(p *Point, k []byte) ([]byte, bool) {
	r := c.ScalarMult(p, k)
	x, _, ok := c.affine(&r)
	return c.p.Bytes(&x), ok
}

// SharedPoint returns kP in the uncompressed form, and false for the point at
// infinity.
func (c *Curve) SharedPoint(p *Point, k []byte) ([]byte, bool) {
	r := c.ScalarMult(p, k)
	return c.Encode(&r)
}

// ValidScalar reports whether k is Size bytes and in [1, n-1]. Only the answer
// depends on the value.
func (c *Curve) ValidScalar(k []byte) bool {
	var s mont.Element
	ok := c.n.SetBytes(&s, k)
	return ok&(1^mont.IsZero(&s)) == 1
}

// digestScalar is bits2int(digest) mod n (RFC 6979 2.3.2): the leftmost bits of
// the digest, as many as the order has.
func (c *Curve) digestScalar(digest []byte) mont.Element {
	var z mont.Element
	c.n.Reduce(&z, digest[:min(len(digest), c.Size())])
	return z
}

// Sign makes an ECDSA signature of digest with the private scalar d, which must
// be valid. The nonce is that of RFC 6979 3.2 with the hash newHash, extra being
// the additional data of section 3.6: fresh random bytes hedge the signature,
// none makes it deterministic. r and s are Size bytes.
func (c *Curve) Sign(d, digest []byte, newHash func() hash.Hash, extra []byte) (r, s []byte) {
	n, size := c.n, c.Size()
	var x mont.Element
	n.SetBytes(&x, d)
	z := c.digestScalar(digest)

	mac := func(key []byte, parts ...[]byte) []byte {
		h := hmac.New(newHash, key)
		for _, p := range parts {
			h.Write(p)
		}
		return h.Sum(nil)
	}
	hlen := newHash().Size()
	v, key := make([]byte, hlen), make([]byte, hlen)
	for i := range v {
		v[i] = 1
	}
	h1 := n.Bytes(&z)
	for _, round := range []byte{0, 1} {
		key = mac(key, v, []byte{round}, d, h1, extra)
		v = mac(key, v)
	}
	t := make([]byte, 0, size+hlen)
	defer func() {
		clear(key)
		clear(v)
		clear(t[:cap(t)])
	}()
	for {
		t = t[:0]
		for len(t) < size {
			v = mac(key, v)
			t = append(t, v...)
		}
		// A refused candidate says nothing about the accepted one, so this
		// loop may branch.
		if k := t[:size]; c.ValidScalar(k) {
			if r, s, ok := c.signWith(&x, &z, k); ok {
				return r, s
			}
		}
		key = mac(key, v, []byte{0})
		v = mac(key, v)
	}
}

// signWith is the signature equation for the nonce k.
func (c *Curve) signWith(d, z *mont.Element, k []byte) (r, s []byte, ok bool) {
	n := c.n
	point := c.BaseMult(k)
	x, _, _ := c.affine(&point)
	var rm mont.Element
	n.Reduce(&rm, c.p.Bytes(&x))

	// s = (z + r d) / k
	var t, km, sm mont.Element
	n.ToMont(&t, &rm)
	n.Mul(&t, &t, d)
	n.Add(&t, &t, z)
	n.SetBytes(&km, k)
	n.ToMont(&km, &km)
	n.Invert(&km, &km)
	n.Mul(&sm, &km, &t)
	if mont.IsZero(&rm)|mont.IsZero(&sm) == 1 {
		return nil, nil, false
	}
	return n.Bytes(&rm), n.Bytes(&sm), true
}

// signatureScalar reads r or s, a big-endian number that may have leading
// zeros, and checks that it is in [1, n-1].
func (c *Curve) signatureScalar(b []byte) (mont.Element, bool) {
	var z mont.Element
	for len(b) > 0 && b[0] == 0 {
		b = b[1:]
	}
	if len(b) == 0 || len(b) > c.Size() {
		return z, false
	}
	full := make([]byte, c.Size())
	copy(full[len(full)-len(b):], b)
	return z, c.n.SetBytes(&z, full) == 1
}

// Verify checks an ECDSA signature. All its inputs are public.
func (c *Curve) Verify(q *Point, digest, r, s []byte) bool {
	n := c.n
	rm, okR := c.signatureScalar(r)
	sm, okS := c.signatureScalar(s)
	if !okR || !okS {
		return false
	}
	z := c.digestScalar(digest)
	var w, u1, u2 mont.Element
	n.ToMont(&w, &sm)
	n.Invert(&w, &w)
	n.Mul(&u1, &w, &z)
	n.Mul(&u2, &w, &rm)
	a := c.BaseMult(n.Bytes(&u1))
	b := c.ScalarMult(q, n.Bytes(&u2))
	c.add(&a, &a, &b)
	x, _, ok := c.affine(&a)
	if !ok {
		return false
	}
	var v mont.Element
	n.Reduce(&v, c.p.Bytes(&x))
	return mont.Equal(&v, &rm) == 1
}
