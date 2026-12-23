package mlkemcore

import (
	"bytes"
	"math/rand/v2"
	"reflect"
	"testing"
)

// The plain forms of the arithmetic, with every step reduced by division, to
// compare the fast ones with.

func refMul(a, b uint16) uint16 { return uint16(uint32(a) * uint32(b) % q) }

func refZetas() (zetas, gammas [n / 2]uint16) {
	var pow [256]uint16
	pow[0] = 1
	for i := 1; i < len(pow); i++ {
		pow[i] = refMul(pow[i-1], 17)
	}
	for i := range zetas {
		r := 0
		for b := range 7 {
			r |= (i >> b & 1) << (6 - b)
		}
		zetas[i], gammas[i] = pow[r], pow[2*r+1]
	}
	return
}

func refNTT(p *poly) {
	zetas, _ := refZetas()
	i := 1
	for length := 128; length >= 2; length /= 2 {
		for start := 0; start < n; start += 2 * length {
			z := zetas[i]
			i++
			for j := start; j < start+length; j++ {
				t := refMul(z, p[j+length])
				p[j+length] = sub(p[j], t)
				p[j] = add(p[j], t)
			}
		}
	}
}

func refInverseNTT(p *poly) {
	zetas, _ := refZetas()
	i := 127
	for length := 2; length <= 128; length *= 2 {
		for start := 0; start < n; start += 2 * length {
			z := zetas[i]
			i--
			for j := start; j < start+length; j++ {
				t := p[j]
				p[j] = add(t, p[j+length])
				p[j+length] = refMul(z, sub(p[j+length], t))
			}
		}
	}
	for j := range p {
		p[j] = refMul(p[j], 3303)
	}
}

func refMulAdd(p, a, b *poly) {
	_, gammas := refZetas()
	for i := range n / 2 {
		a0, a1, b0, b1 := a[2*i], a[2*i+1], b[2*i], b[2*i+1]
		p[2*i] = add(p[2*i], add(refMul(a0, b0), refMul(refMul(a1, b1), gammas[i])))
		p[2*i+1] = add(p[2*i+1], add(refMul(a0, b1), refMul(a1, b0)))
	}
}

// refCBD is Algorithm 8 a bit at a time.
func refCBD(p *poly, buf []byte, eta int) {
	at := func(i int) uint16 { return uint16(buf[i/8]>>(i%8)) & 1 }
	for i := range p {
		var v uint16
		for j := range eta {
			v = add(v, at(2*i*eta+j))
			v = sub(v, at(2*i*eta+eta+j))
		}
		p[i] = v
	}
}

// testPolys gives polynomials with coefficients below limit: the edges and
// random ones.
func testPolys(limit int) []poly {
	r := rand.New(rand.NewPCG(1, uint64(limit)))
	out := make([]poly, 4, 500)
	for i := range n {
		out[1][i] = uint16(limit - 1)
		out[2][i] = uint16((i & 1) * (limit - 1))
		out[3][i] = uint16((i >> 7) * (limit - 1))
	}
	for range 400 {
		var p poly
		for i := range p {
			p[i] = uint16(r.IntN(limit))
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
		got, want = p, p
		got.inverseNTT()
		refInverseNTT(&want)
		if got != want {
			t.Fatalf("inverseNTT of polynomial %d differs", i)
		}
	}
}

func TestProductsAgainstReference(t *testing.T) {
	ps := testPolys(q)
	for i := range ps {
		var sum wide
		var got, want poly
		for k := range 4 {
			a, b := &ps[i], &ps[(i+k)%len(ps)]
			if i < 4 {
				b = a
			}
			sum.mulAdd(a, b)
			refMulAdd(&want, a, b)
		}
		sum.reduce(&got)
		if got != want {
			t.Fatalf("sum of products %d differs", i)
		}
	}
}

func TestCBDAgainstReference(t *testing.T) {
	r := rand.New(rand.NewPCG(2, 3))
	for i := range 500 {
		var buf [64 * 3]byte
		for j := range buf {
			switch i {
			case 0:
			case 1:
				buf[j] = 0xff
			default:
				buf[j] = byte(r.Uint32())
			}
		}
		for _, eta := range []int{2, 3} {
			var got, want poly
			cbd(&got, &buf, eta)
			refCBD(&want, buf[:], eta)
			if got != want {
				t.Fatalf("eta %d, input %d differs", eta, i)
			}
		}
	}
}

func TestPackingAgainstReference(t *testing.T) {
	for _, d := range []uint{4, 10} {
		for i, p := range testPolys(1 << d) {
			prefix := []byte{1, 2, 3}
			b := pack(bytes.Clone(prefix), &p, d)
			if !bytes.Equal(b, packBits(prefix, &p, d)) {
				t.Fatalf("d=%d: pack of polynomial %d differs", d, i)
			}
			var got, want poly
			unpack(&got, b[3:], d)
			unpackBits(&want, b[3:], d)
			if got != want || got != p {
				t.Fatalf("d=%d: unpack of polynomial %d differs", d, i)
			}
		}
	}
}

// The public half of a private key stands for the encapsulation key without
// being parsed again, so the two must be the same.
func TestPublicHalfEqualsParsedKey(t *testing.T) {
	for _, p := range []Params{P512, P768, P1024} {
		sk := NewPrivateKey(p, make([]byte, SeedSize))
		parsed, ok := ParsePublicKey(p, sk.PublicKey().Bytes())
		if !ok || !reflect.DeepEqual(parsed, sk.PublicKey()) {
			t.Fatalf("k=%d: the parsed key differs", p.K)
		}
	}
}
