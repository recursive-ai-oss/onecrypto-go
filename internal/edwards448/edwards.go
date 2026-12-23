// Package edwards448 is the group of edwards448, the curve
// x^2 + y^2 = 1 + d x^2 y^2 with d = -39081 (RFC 7748 4.2).
//
// Everything runs in constant time except what says otherwise in its name or
// comment: decoding, and the multiplication used for verification.
//
// The addition and doubling formulas are those of Hisil, Wong, Carter and
// Dawson, "Twisted Edwards Curves Revisited" (2008), for a = 1 in extended
// coordinates. Since d is not a square the addition is complete: it holds for
// every pair of points, so nothing branches on the inputs.
package edwards448

import (
	"crypto/subtle"
	"encoding/binary"
	"sync"

	"recursiveai.org/go/onecrypto/internal/field448"
)

// Size is the length of an encoded point.
const Size = 57

// ScalarSize is the length of a little-endian scalar.
const ScalarSize = 56

// d is -dNegated.
const dNegated = 39081

// basePoint is the encoding of B (RFC 8032 5.2).
var basePoint = [Size]byte{
	0x14, 0xfa, 0x30, 0xf2, 0x5b, 0x79, 0x08, 0x98, 0xad, 0xc8, 0xd7, 0x4e, 0x2c, 0x13, 0xbd, 0xfd,
	0xc4, 0x39, 0x7c, 0xe6, 0x1c, 0xff, 0xd3, 0x3a, 0xd7, 0xc2, 0xa0, 0x05, 0x1e, 0x9c, 0x78, 0x87,
	0x40, 0x98, 0xa3, 0x6c, 0x73, 0x73, 0xea, 0x4b, 0x62, 0xc7, 0xc9, 0x56, 0x37, 0x20, 0x76, 0x88,
	0x24, 0xbc, 0xb6, 0x6e, 0x71, 0x46, 0x3f, 0x69, 0x00,
}

// Point is (x, y) = (X/Z, Y/Z) with T = XY/Z. The zero value is not a point.
type Point struct{ x, y, z, t field448.Element }

// cached is a point ready to be added: (X, Y, Z, dT).
type cached struct{ x, y, z, dt field448.Element }

// affine is a cached point with Z = 1, as the tables of fixed points hold.
type affine struct{ x, y, dt field448.Element }

func identity() Point {
	return Point{y: field448.Element{1}, z: field448.Element{1}}
}

// timesD sets z = d x.
func timesD(z, x *field448.Element) {
	z.MultiplySmall(x, dNegated)
	z.Negate(z)
}

func (c *cached) set(p *Point) {
	c.x, c.y, c.z = p.x, p.y, p.z
	timesD(&c.dt, &p.t)
}

// add sets v = p + q.
func (v *Point) add(p *Point, q *cached) *Point {
	var d field448.Element
	d.Multiply(&p.z, &q.z)
	return v.addParts(p, &q.x, &q.y, &q.dt, &d)
}

// addAffine sets v = p + q, one multiplication cheaper than add.
func (v *Point) addAffine(p *Point, q *affine) *Point {
	d := p.z
	return v.addParts(p, &q.x, &q.y, &q.dt, &d)
}

// addParts is the addition of p and the point (x, y, dt), with d the product of
// the two Z coordinates. d is overwritten.
func (v *Point) addParts(p *Point, x, y, dt, d *field448.Element) *Point {
	var a, b, c, e, f, g, h, s field448.Element
	a.Multiply(&p.x, x)
	b.Multiply(&p.y, y)
	c.Multiply(&p.t, dt)
	e.Add(&p.x, &p.y)
	s.Add(x, y)
	e.Multiply(&e, &s)
	e.Subtract(&e, &a)
	e.Subtract(&e, &b)
	f.Subtract(d, &c)
	g.Add(d, &c)
	h.Subtract(&b, &a)
	v.x.Multiply(&e, &f)
	v.y.Multiply(&g, &h)
	v.z.Multiply(&f, &g)
	v.t.Multiply(&e, &h)
	return v
}

// double sets v = 2p. It does not read p.t, and sets v.t only if withT: a
// doubling that another doubling follows can leave it out.
func (v *Point) double(p *Point, withT bool) *Point {
	var b, c, d, e, f, g, h, zz field448.Element
	b.Add(&p.x, &p.y)
	b.Square(&b)
	c.Square(&p.x)
	d.Square(&p.y)
	g.Add(&c, &d)
	zz.Square(&p.z)
	f.Subtract(&g, &zz)
	f.Subtract(&f, &zz)
	e.Subtract(&b, &g)
	h.Subtract(&c, &d)
	v.x.Multiply(&e, &f)
	v.y.Multiply(&g, &h)
	v.z.Multiply(&g, &f)
	if withT {
		v.t.Multiply(&e, &h)
	}
	return v
}

// Negate sets v = -p.
func (v *Point) Negate(p *Point) *Point {
	v.x.Negate(&p.x)
	v.t.Negate(&p.t)
	v.y, v.z = p.y, p.z
	return v
}

func (v *Point) isIdentity() bool {
	return v.x.IsZero()&v.y.Equal(&v.z) == 1
}

// HasSmallOrder reports whether the order of v divides the cofactor 4.
func (v *Point) HasSmallOrder() bool {
	var t Point
	t.double(v, false)
	return t.double(&t, false).isIdentity()
}

// encode is RFC 8032 5.2.2, with the inverse of Z at hand.
func (v *Point) encode(zInverse *field448.Element) []byte {
	var x, y field448.Element
	x.Multiply(&v.x, zInverse)
	y.Multiply(&v.y, zInverse)
	out := make([]byte, Size)
	b := y.Bytes()
	copy(out, b[:])
	out[56] = byte(x.IsOdd()) << 7
	return out
}

// Encode returns the encoding of v.
func (v *Point) Encode() []byte {
	var inv field448.Element
	inv.Invert(&v.z)
	return v.encode(&inv)
}

// EncodePair returns the encodings of p and q with one inversion in place of
// two. Z is never zero.
func EncodePair(p, q *Point) ([]byte, []byte) {
	var inv, ip, iq field448.Element
	inv.Multiply(&p.z, &q.z)
	inv.Invert(&inv)
	ip.Multiply(&inv, &q.z)
	iq.Multiply(&inv, &p.z)
	return p.encode(&ip), q.encode(&iq)
}

// MontgomeryU returns the u-coordinate on curve448 of the image of v under the
// 4-isogeny u = y^2/x^2 (RFC 7748 4.2), which takes B to the base point u = 5.
// The two points of order at most 2, where x is zero, give zero, as X448 does.
func (v *Point) MontgomeryU() [56]byte {
	var inv, u field448.Element
	inv.Square(&v.x)
	inv.Invert(&inv)
	u.Square(&v.y)
	u.Multiply(&u, &inv)
	return u.Bytes()
}

// Decode sets v to the point b encodes (RFC 8032 5.2.3). It rejects every
// non-canonical encoding. Encoded points are public, so it may branch on them.
func (v *Point) Decode(b []byte) bool {
	if len(b) != Size || b[56]&0x7f != 0 {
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
	w.MultiplySmall(&yy, dNegated)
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
	v.t.Multiply(&x, &y)
	return true
}

func base() Point {
	var p Point
	if !p.Decode(basePoint[:]) {
		panic("edwards448: bad base point")
	}
	return p
}

// toAffine sets out[i] to in[i] with Z = 1, using one inversion for all of them
// (Montgomery's trick). The points are public.
func toAffine(out []affine, in []Point) {
	products := make([]field448.Element, len(in))
	var acc field448.Element
	acc.SetOne()
	for i := range in {
		products[i] = acc
		acc.Multiply(&acc, &in[i].z)
	}
	acc.Invert(&acc)
	for i := len(in) - 1; i >= 0; i-- {
		var inv, t field448.Element
		inv.Multiply(&acc, &products[i])
		acc.Multiply(&acc, &in[i].z)
		out[i].x.Multiply(&in[i].x, &inv)
		out[i].y.Multiply(&in[i].y, &inv)
		t.Multiply(&out[i].x, &out[i].y)
		timesD(&out[i].dt, &t)
	}
}

// A scalar is used in 112 signed digits of 4 bits and a last carry, two digits
// to a table.
const (
	digitCount = 2*ScalarSize + 1
	baseTableN = ScalarSize + 1
)

// baseTables holds, for each byte i of a scalar, the multiples 1 to 8 of
// 256^i B. The extra last table serves the carry out of the top digit.
var baseTables = sync.OnceValue(func() *[baseTableN][8]affine {
	p := base()
	points := make([]Point, 8*baseTableN)
	for i := range baseTableN {
		row := points[8*i:][:8]
		row[0] = p
		var c cached
		c.set(&p)
		for j := 1; j < 8; j++ {
			row[j].add(&row[j-1], &c)
		}
		for range 8 {
			p.double(&p, true)
		}
	}
	flat := make([]affine, len(points))
	toAffine(flat, points)
	t := new([baseTableN][8]affine)
	for i := range t {
		copy(t[i][:], flat[8*i:])
	}
	return t
})

// signedDigits writes s as the sum of d[i] 16^i with every digit in [-8, 7]
// except the last, which is 0 or 1. It runs in constant time.
func signedDigits(d *[digitCount]int8, s []byte) {
	_ = s[ScalarSize-1]
	carry := 0
	for i := range 2 * ScalarSize {
		n := int(s[i/2]>>(4*(i&1))&15) + carry
		carry = (n + 8) >> 4
		d[i] = int8(n - carry<<4)
	}
	d[2*ScalarSize] = int8(carry)
}

// selectMultiple sets v to digit times the point whose multiples 1 to 8 are in
// t, for digit in [-8, 8], reading every entry so that the memory accessed does
// not depend on digit.
func selectMultiple(v *affine, t *[8]affine, digit int8) {
	negative := int(uint8(digit) >> 7)
	magnitude := uint8((int(digit) ^ -negative) + negative)
	*v = affine{y: field448.Element{1}}
	for i := range t {
		c := subtle.ConstantTimeByteEq(uint8(i+1), magnitude)
		v.x.Select(&t[i].x, &v.x, c)
		v.y.Select(&t[i].y, &v.y, c)
		v.dt.Select(&t[i].dt, &v.dt, c)
	}
	var x, dt field448.Element
	x.Negate(&v.x)
	dt.Negate(&v.dt)
	v.x.Select(&x, &v.x, negative)
	v.dt.Select(&dt, &v.dt, negative)
}

// ScalarBaseMult sets v = sB for a little-endian scalar of ScalarSize bytes,
// which need not be reduced, in constant time.
func (v *Point) ScalarBaseMult(s []byte) *Point {
	t := baseTables()
	var digits [digitCount]int8
	signedDigits(&digits, s)
	var q affine
	*v = identity()
	// The odd digits first, then four doublings, then the even ones.
	for i := range ScalarSize {
		selectMultiple(&q, &t[i], digits[2*i+1])
		v.addAffine(v, &q)
	}
	for i := range 4 {
		v.double(v, i == 3)
	}
	for i := range baseTableN {
		selectMultiple(&q, &t[i], digits[2*i])
		v.addAffine(v, &q)
	}
	clear(digits[:])
	q = affine{}
	return v
}

// Window widths of the non-adjacent forms below.
const (
	baseWidth  = 8
	pointWidth = 5
	nafSize    = 8*ScalarSize + 1
)

// baseOdd holds B, 3B, 5B and so on up to 127B.
var baseOdd = sync.OnceValue(func() *[1 << (baseWidth - 2)]affine {
	var points [1 << (baseWidth - 2)]Point
	points[0] = base()
	var two Point
	var c cached
	c.set(two.double(&points[0], true))
	for i := 1; i < len(points); i++ {
		points[i].add(&points[i-1], &c)
	}
	t := new([1 << (baseWidth - 2)]affine)
	toAffine(t[:], points[:])
	return t
})

// nonAdjacentForm writes s as the sum of d[i] 2^i where each digit is zero or
// odd and below 2^(w-1) in magnitude, and no two of any w neighbours are both
// nonzero. d must be zero. Its time depends on s.
func nonAdjacentForm(d *[nafSize]int8, s []byte, w int) {
	var words [ScalarSize/8 + 1]uint64
	for i := range ScalarSize / 8 {
		words[i] = binary.LittleEndian.Uint64(s[8*i:])
	}
	carry := uint64(0)
	for i := 0; i < nafSize; {
		word, bit := i/64, i%64
		window := words[word] >> bit
		if bit > 64-w && word+1 < len(words) {
			window |= words[word+1] << (64 - bit)
		}
		window = carry + window&(1<<w-1)
		if window&1 == 0 {
			i++
			continue
		}
		carry = window >> (w - 1) & 1
		d[i] = int8(int(window) - int(carry)<<w)
		i += w
	}
}

// VarTimeDoubleBaseMult sets v = aA + bB for little-endian scalars of
// ScalarSize bytes. Its time depends on the scalars and on A: for public values
// only.
func (v *Point) VarTimeDoubleBaseMult(a []byte, A *Point, b []byte) *Point {
	var aDigits, bDigits [nafSize]int8
	nonAdjacentForm(&aDigits, a, pointWidth)
	nonAdjacentForm(&bDigits, b, baseWidth)

	// A, 3A, 5A and so on up to 15A.
	var odd [1 << (pointWidth - 2)]cached
	var two, p Point
	var c cached
	c.set(two.double(A, true))
	p = *A
	odd[0].set(&p)
	for i := 1; i < len(odd); i++ {
		odd[i].set(p.add(&p, &c))
	}

	bOdd := baseOdd()
	i := nafSize - 1
	for i >= 0 && aDigits[i] == 0 && bDigits[i] == 0 {
		i--
	}
	r := identity()
	for ; i >= 0; i-- {
		da, db := int(aDigits[i]), int(bDigits[i])
		r.double(&r, da != 0 || db != 0 || i == 0)
		if da > 0 {
			r.add(&r, &odd[da/2])
		} else if da < 0 {
			q := odd[-da/2]
			q.x.Negate(&q.x)
			q.dt.Negate(&q.dt)
			r.add(&r, &q)
		}
		if db > 0 {
			r.addAffine(&r, &bOdd[db/2])
		} else if db < 0 {
			q := bOdd[-db/2]
			q.x.Negate(&q.x)
			q.dt.Negate(&q.dt)
			r.addAffine(&r, &q)
		}
	}
	*v = r
	return v
}
