package mldsa

import (
	"bytes"
	"crypto/sha3"
	"math/bits"
	"math/rand/v2"
	"testing"
)

// The plain forms of the arithmetic, with every step reduced by division, to
// compare the fast ones with.

func refMul(a, b uint32) uint32 { return uint32(uint64(a) * uint64(b) % q) }

func refZetas() (z [n]uint32) {
	var pow [n]uint32
	pow[0] = 1
	for i := 1; i < n; i++ {
		pow[i] = refMul(pow[i-1], 1753)
	}
	for i := range z {
		z[i] = pow[bits.Reverse8(uint8(i))]
	}
	return z
}

func refNTT(p *poly) {
	zetas := refZetas()
	m := 0
	for length := 128; length >= 1; length /= 2 {
		for start := 0; start < n; start += 2 * length {
			m++
			for j := start; j < start+length; j++ {
				t := refMul(zetas[m], p[j+length])
				p[j+length] = sub(p[j], t)
				p[j] = add(p[j], t)
			}
		}
	}
}

func refInverseNTT(p *poly) {
	zetas := refZetas()
	m := n
	for length := 1; length < n; length *= 2 {
		for start := 0; start < n; start += 2 * length {
			m--
			for j := start; j < start+length; j++ {
				t := p[j]
				p[j] = add(t, p[j+length])
				p[j+length] = refMul(q-zetas[m], sub(t, p[j+length]))
			}
		}
	}
	for j := range p {
		p[j] = refMul(p[j], 8347681) // 256^-1
	}
}

// testPolys gives polynomials with coefficients below limit: the edges and
// random ones.
func testPolys(limit uint32) []poly {
	r := rand.New(rand.NewPCG(1, uint64(limit)))
	out := make([]poly, 4, 300)
	for i := range n {
		out[1][i] = limit - 1
		out[2][i] = uint32(i&1) * (limit - 1)
		out[3][i] = uint32(i>>7) * (limit - 1)
	}
	for range 200 {
		var p poly
		for i := range p {
			p[i] = r.Uint32N(limit)
		}
		out = append(out, p)
	}
	return out
}

func TestNTTAgainstReference(t *testing.T) {
	for i, p := range testPolys(q) {
		got, want := p, p
		got.ntt()
		refNTT(&want)
		if got != want {
			t.Fatalf("ntt of polynomial %d differs", i)
		}
	}
}

// TestProductsAgainstReference takes sums of up to eight products, one factor
// of which may be q, through the one reduction and the inverse NTT.
func TestProductsAgainstReference(t *testing.T) {
	as, bs := testPolys(q+1), testPolys(q)
	for i := range as {
		for _, terms := range []int{1, 8} {
			var sum wide
			var want poly
			for k := range terms {
				a, b := &as[i], &bs[(i+k)%len(bs)]
				if i < 4 {
					b = &bs[i]
				}
				sum.mulAdd(a, b)
				for j := range want {
					want[j] = add(want[j], refMul(a[j], b[j]))
				}
			}
			var got poly
			sum.reduce(&got)
			if terms == 1 {
				var one poly
				one.product(&as[i], &bs[i])
				if one != got {
					t.Fatalf("product %d differs", i)
				}
			}
			got.inverseNTT()
			refInverseNTT(&want)
			if got != want {
				t.Fatalf("sum of %d products, polynomial %d: differs", terms, i)
			}
		}
	}
	// The largest input the inverse NTT takes.
	for i, p := range bs {
		// montReduce(a * 2^32) is a, so feed p through a product with R.
		var got, r poly
		for j := range r {
			r[j] = (1 << 32) % q
		}
		got.product(&p, &r)
		if got != p {
			t.Fatalf("product with R changes polynomial %d", i)
		}
		got.inverseNTT()
		want := p
		refInverseNTT(&want)
		for j := range want {
			want[j] = refMul(want[j], (1<<32)%q) // the R that inverseNTT supplies
		}
		if got != want {
			t.Fatalf("inverseNTT of polynomial %d differs", i)
		}
	}
}

func TestReduce(t *testing.T) {
	for _, base := range []uint32{0, 1 << 23, q * 17, 1<<32 - 1<<16} {
		for i := range uint32(1 << 16) {
			if x := base + i; reduce(x) != x%q {
				t.Fatalf("reduce(%d) = %d", x, reduce(x))
			}
		}
	}
}

func TestPackingAgainstReference(t *testing.T) {
	for _, width := range []uint{4, 6, 18, 20} {
		for i, p := range testPolys(1 << width) {
			prefix := []byte{1, 2, 3}
			b := pack(bytes.Clone(prefix), &p, width)
			if !bytes.Equal(b, packBits(prefix, &p, width)) {
				t.Fatalf("width %d: pack of polynomial %d differs", width, i)
			}
			var got, want poly
			unpack(&got, b[3:], width)
			unpackBits(&want, b[3:], width)
			if got != want || got != p {
				t.Fatalf("width %d: unpack of polynomial %d differs", width, i)
			}
		}
	}
}

// TestSampleInBallAgainstReference reads the stream a byte at a time, over
// enough seeds that some need a second block.
func TestSampleInBallAgainstReference(t *testing.T) {
	for i := range 2000 {
		seed := []byte{byte(i), byte(i >> 8)}
		tau := []int{39, 49, 60}[i%3]
		x := sha3.NewSHAKE256()
		x.Write(seed)
		var signs [8]byte
		x.Read(signs[:])
		var want, got poly
		var j [1]byte
		for c := n - tau; c < n; c++ {
			for x.Read(j[:]); int(j[0]) > c; x.Read(j[:]) {
			}
			want[c] = want[j[0]]
			bit := c + tau - n
			want[j[0]] = 1
			if signs[bit/8]>>(bit%8)&1 != 0 {
				want[j[0]] = q - 1
			}
		}
		sampleInBall(&got, seed, tau)
		if got != want {
			t.Fatalf("seed %d differs", i)
		}
	}
}
