package mont

import (
	"math/big"
	"math/rand/v2"
	"testing"
)

// The fields and orders in use, and moduli at the extremes of each width.
var moduli = []string{
	"a9fb57dba1eea9bc3e660a909d838d726e3bf623d52620282013481d1f6e5377",
	"a9fb57dba1eea9bc3e660a909d838d718c397aa3b561a6f7901e0e82974856a7",
	"8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b412b1da197fb71123acd3a729901d1a71874700133107ec53",
	"8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b31f166e6cac0425a7cf3ab6af6b7fc3103b883202e9046565",
	"aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca703308717d4d9b009bc66842aecda12ae6a380e62881ff2f2d82c68528aa6056583a48f3",
	"aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca70330870553e5c414ca92619418661197fac10471db1d381085ddaddb58796829ca90069",
	"3fffffffffffffffffffffffffffffffffffffffffffffffffffffff7cca23e9c44edb49aed63690216cc2728dc58f552378c292ab5844f3",
	"ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
	"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	"0000000000000003",
}

func element(m *Modulus, v *big.Int) Element {
	var z Element
	if m.SetBytes(&z, v.FillBytes(make([]byte, m.Size()))) != 1 {
		panic("out of range")
	}
	return z
}

func TestAgainstBig(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	random := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(r.Uint32())
			if r.IntN(3) == 0 {
				b[i] = 0xff
			}
		}
		return b
	}
	for _, s := range moduli {
		m := New(s)
		p, _ := new(big.Int).SetString(s, 16)
		R := new(big.Int).Lsh(big.NewInt(1), uint(8*m.Size()))
		rinv := new(big.Int).ModInverse(R, p)
		values := []*big.Int{new(big.Int), big.NewInt(1), big.NewInt(2), new(big.Int).Sub(p, big.NewInt(1)), new(big.Int).Sub(p, big.NewInt(2))}
		for range 40 {
			values = append(values, new(big.Int).Mod(new(big.Int).SetBytes(random(m.Size())), p))
		}
		for i, v := range values {
			values[i] = v.Mod(v, p)
		}
		same := func(what string, got *Element, want *big.Int) {
			t.Helper()
			want = new(big.Int).Mod(want, p)
			if new(big.Int).SetBytes(m.Bytes(got)).Cmp(want) != 0 {
				t.Fatalf("%s mod %s: got %x want %x", what, s[:16], m.Bytes(got), want)
			}
		}
		for _, a := range values {
			x := element(m, a)
			for _, b := range values {
				y := element(m, b)
				var z Element
				m.Add(&z, &x, &y)
				same("add", &z, new(big.Int).Add(a, b))
				m.Sub(&z, &x, &y)
				same("sub", &z, new(big.Int).Sub(a, b))
				m.Mul(&z, &x, &y)
				same("mul", &z, new(big.Int).Mul(new(big.Int).Mul(a, b), rinv))
				if (Equal(&x, &y) == 1) != (a.Cmp(b) == 0) {
					t.Fatal("equal")
				}
			}
			var z Element
			m.ToMont(&z, &x)
			same("to", &z, new(big.Int).Mul(a, R))
			if p.ProbablyPrime(10) {
				m.Invert(&z, &z)
				m.FromMont(&z, &z)
				want := new(big.Int).ModInverse(a, p)
				if a.Sign() == 0 {
					want = a
				}
				same("invert", &z, want)
			}
			if (IsZero(&x) == 1) != (a.Sign() == 0) {
				t.Fatal("zero")
			}
		}
		for n := range 3*m.Size() + 2 {
			for range 4 {
				b := random(n)
				var z Element
				m.Reduce(&z, b)
				same("reduce", &z, new(big.Int).SetBytes(b))
			}
		}
		// SetBytes refuses m itself and anything above.
		var z Element
		if m.SetBytes(&z, p.FillBytes(make([]byte, m.Size()))) != 0 || IsZero(&z) != 1 {
			t.Fatal("modulus accepted")
		}
		if m.SetBytes(&z, make([]byte, m.Size()+1)) != 0 {
			t.Fatal("wrong length accepted")
		}
	}
}
