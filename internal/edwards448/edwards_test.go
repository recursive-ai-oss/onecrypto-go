package edwards448

import (
	"bytes"
	"math/rand/v2"
	"testing"

	"recursiveai.org/go/onecrypto/internal/field448"
)

// refAdd is the projective addition of RFC 8032 5.2.4.
func refAdd(p, q *Point) Point {
	var a, b, c, d, e, f, g, h, s, t field448.Element
	a.Multiply(&p.z, &q.z)
	b.Square(&a)
	c.Multiply(&p.x, &q.x)
	d.Multiply(&p.y, &q.y)
	e.Multiply(&c, &d)
	e.Multiply(&e, &field448.Element{dNegated}) // -d*C*D, so F and G swap their signs
	f.Add(&b, &e)
	g.Subtract(&b, &e)
	s.Add(&p.x, &p.y)
	t.Add(&q.x, &q.y)
	h.Multiply(&s, &t)
	h.Subtract(&h, &c)
	h.Subtract(&h, &d)
	var v Point
	t.Multiply(&a, &f)
	v.x.Multiply(&t, &h)
	s.Subtract(&d, &c)
	t.Multiply(&a, &g)
	v.y.Multiply(&t, &s)
	v.z.Multiply(&f, &g)
	return v
}

// refMult is sP by doubling and adding, one bit at a time.
func refMult(s []byte, p Point) Point {
	r := identity()
	for i := 8*len(s) - 1; i >= 0; i-- {
		r = refAdd(&r, &r)
		if s[i/8]>>(i%8)&1 == 1 {
			r = refAdd(&r, &p)
		}
	}
	return r
}

// scalars returns edge values, among them those whose digits all carry, and
// random ones.
func scalars() [][]byte {
	fill := func(b byte) []byte { return bytes.Repeat([]byte{b}, ScalarSize) }
	one := func(i int, b byte) []byte {
		s := fill(0)
		s[i] = b
		return s
	}
	// L, the order of B (RFC 8032 5.2), and 4L, which is the only multiple of L
	// that X448 clamping leaves alone.
	l := []byte{
		0xf3, 0x44, 0x58, 0xab, 0x92, 0xc2, 0x78, 0x23, 0x55, 0x8f, 0xc5, 0x8d, 0x72, 0xc2, 0x6c, 0x21,
		0x90, 0x36, 0xd6, 0xae, 0x49, 0xdb, 0x4e, 0xc4, 0xe9, 0x23, 0xca, 0x7c, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f,
	}
	four := make([]byte, ScalarSize)
	carry := 0
	for i := range l {
		carry += 4 * int(l[i])
		four[i], carry = byte(carry), carry>>8
	}
	out := [][]byte{
		fill(0), one(0, 1), one(0, 2), one(0, 8), one(55, 0x80), one(55, 0xff), one(7, 0x80), one(8, 1),
		fill(0xff), fill(0x88), fill(0x77), fill(0x78), fill(0x80), fill(0x0f), fill(0xf0), l, four,
	}
	r := rand.NewChaCha8([32]byte{1})
	for range 12 {
		s := make([]byte, ScalarSize)
		r.Read(s)
		out = append(out, s)
	}
	return out
}

func TestScalarBaseMult(t *testing.T) {
	b := base()
	for _, s := range scalars() {
		want := refMult(s, b)
		var got Point
		if !bytes.Equal(got.ScalarBaseMult(s).Encode(), want.Encode()) {
			t.Fatalf("scalar %x", s)
		}
		// T has to stay XY/Z for the point to be added to.
		var xy, tz field448.Element
		xy.Multiply(&got.x, &got.y)
		tz.Multiply(&got.t, &got.z)
		if xy.Equal(&tz) != 1 {
			t.Fatalf("scalar %x: wrong T", s)
		}
		first, second := EncodePair(&got, &b)
		if !bytes.Equal(first, want.Encode()) || !bytes.Equal(second, basePoint[:]) {
			t.Fatalf("scalar %x: pair", s)
		}
	}
}

func TestVarTimeDoubleBaseMult(t *testing.T) {
	b := base()
	all := scalars()
	// A point outside the subgroup of B, of order 4L: B plus (1, 0).
	mixed := refAdd(&b, &Point{x: field448.Element{1}, z: field448.Element{1}})
	var small Point
	small.x.SetOne()
	small.z.SetOne()
	points := []Point{b, mixed, small, identity()}
	var multiple Point
	points = append(points, *multiple.ScalarBaseMult(all[len(all)-1]))
	for i, a := range all {
		c := all[(i*7+3)%len(all)]
		p := points[i%len(points)]
		// Decoding sets T.
		if !p.Decode(p.Encode()) {
			t.Fatal("decode")
		}
		x, y := refMult(a, p), refMult(c, b)
		want := refAdd(&x, &y)
		var got Point
		if !bytes.Equal(got.VarTimeDoubleBaseMult(a, &p, c).Encode(), want.Encode()) {
			t.Fatalf("scalars %x and %x, point %d", a, c, i%len(points))
		}
	}
}

func TestGroup(t *testing.T) {
	b := base()
	all := scalars()
	var two, p Point
	two.double(&b, true)
	var c cached
	c.set(&b)
	want := refAdd(&b, &b)
	for _, got := range []*Point{&two, p.add(&b, &c)} {
		if !bytes.Equal(got.Encode(), want.Encode()) {
			t.Fatal("2B")
		}
	}
	var q, neg, sum Point
	q.ScalarBaseMult(all[len(all)-1])
	c.set(neg.Negate(&q))
	if !sum.add(&q, &c).isIdentity() {
		t.Fatal("q - q")
	}
}
