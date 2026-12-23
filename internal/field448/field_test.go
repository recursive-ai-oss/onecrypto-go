package field448

import (
	"math/big"
	"math/rand/v2"
	"slices"
	"testing"
)

var p = new(big.Int).Sub(new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 448), new(big.Int).Lsh(big.NewInt(1), 224)), big.NewInt(1))

func value(x *Element) *big.Int {
	v := new(big.Int)
	for i := 7; i >= 0; i-- {
		v.Lsh(v, 56)
		v.Add(v, new(big.Int).SetUint64(x[i]))
	}
	return v
}

func canonical(v *big.Int) [Size]byte {
	var b [Size]byte
	new(big.Int).Mod(v, p).FillBytes(b[:])
	slices.Reverse(b[:])
	return b
}

// samples returns edge values, including the loosest limbs the operations
// accept, and random ones.
func samples() []Element {
	const loose = 1<<56 + 1<<9
	var all Element
	for i := range all {
		all[i] = loose
	}
	pm := Element{mask, mask, mask, mask, mask - 1, mask, mask, mask}
	pm1, pp1, top := pm, pm, Element{}
	pm1[0]--
	pp1[0]++
	top[7] = mask
	out := []Element{{}, {1}, {2}, {mask}, {0, 0, 0, 0, 1}, pm, pm1, pp1, all, top,
		{mask, mask, mask, mask, mask, mask, mask, mask}, {loose, 0, 0, 0, loose}}
	r := rand.New(rand.NewPCG(1, 2))
	for range 60 {
		var e Element
		for i := range e {
			switch r.IntN(4) {
			case 0:
				e[i] = loose - r.Uint64N(3)
			case 1:
				e[i] = mask - r.Uint64N(3)
			default:
				e[i] = r.Uint64N(mask + 1)
			}
		}
		out = append(out, e)
	}
	return out
}

func check(t *testing.T, what string, got *Element, want *big.Int) {
	t.Helper()
	if got.Bytes() != canonical(want) {
		t.Fatalf("%s: wrong value (limbs %x)", what, *got)
	}
	for _, l := range got {
		if l > 1<<56+1<<9 {
			t.Fatalf("%s: limb too large (%x)", what, *got)
		}
	}
}

func TestAgainstBig(t *testing.T) {
	s := samples()
	for _, a := range s {
		for _, b := range s {
			var z Element
			check(t, "add", z.Add(&a, &b), new(big.Int).Add(value(&a), value(&b)))
			check(t, "subtract", z.Subtract(&a, &b), new(big.Int).Sub(value(&a), value(&b)))
			check(t, "multiply", z.Multiply(&a, &b), new(big.Int).Mul(value(&a), value(&b)))
			want := 0
			if canonical(value(&a)) == canonical(value(&b)) {
				want = 1
			}
			if a.Equal(&b) != want {
				t.Fatal("equal")
			}
		}
	}
	exp := new(big.Int).Rsh(new(big.Int).Sub(p, big.NewInt(3)), 2)
	for _, a := range s {
		var z Element
		check(t, "square", z.Square(&a), new(big.Int).Mul(value(&a), value(&a)))
		for _, n := range []uint32{0, 1, 39081, 1<<32 - 1} {
			check(t, "multiply small", z.MultiplySmall(&a, n), new(big.Int).Mul(value(&a), big.NewInt(int64(n))))
		}
		check(t, "negate", z.Negate(&a), new(big.Int).Neg(value(&a)))
		check(t, "pow", z.PowP34(&a), new(big.Int).Exp(value(&a), exp, p))
		check(t, "invert", z.Invert(&a), new(big.Int).Exp(value(&a), new(big.Int).Sub(p, big.NewInt(2)), p))
		// A chain of operations feeds loose outputs back in.
		v := value(&a)
		z = a
		for range 100 {
			z.Multiply(&z, &z)
			z.Subtract(&z, &a)
			z.Add(&z, &z)
			v.Mul(v, v).Sub(v, value(&a)).Lsh(v, 1).Mod(v, p)
		}
		check(t, "chain", &z, v)
	}
}

// Random limbs up to the loosest the operations accept, with results also
// written over an operand.
func TestProducts(t *testing.T) {
	const loose = 1<<56 + 1<<9
	r := rand.New(rand.NewPCG(3, 4))
	for range 3000 {
		var a, b Element
		for i := range a {
			a[i], b[i] = r.Uint64N(loose+1), loose-r.Uint64N(1<<(1+r.IntN(56)))
		}
		z := a
		check(t, "multiply", z.Multiply(&z, &b), new(big.Int).Mul(value(&a), value(&b)))
		z = b
		check(t, "multiply", z.Multiply(&a, &z), new(big.Int).Mul(value(&a), value(&b)))
		z = a
		check(t, "square", z.Square(&z), new(big.Int).Mul(value(&a), value(&a)))
	}
}

func TestSetBytes(t *testing.T) {
	two448 := new(big.Int).Lsh(big.NewInt(1), 448)
	values := []*big.Int{big.NewInt(0), big.NewInt(1), new(big.Int).Sub(p, big.NewInt(1)), p,
		new(big.Int).Add(p, big.NewInt(1)), new(big.Int).Sub(two448, big.NewInt(1))}
	for _, a := range samples() {
		values = append(values, new(big.Int).Mod(value(&a), two448))
	}
	for _, v := range values {
		var b [Size]byte
		v.FillBytes(b[:])
		slices.Reverse(b[:])
		var z Element
		want := 0
		if v.Cmp(p) < 0 {
			want = 1
		}
		if got := z.SetBytes(b[:]); got != want {
			t.Fatalf("canonical flag %d for %x", got, v)
		}
		check(t, "set bytes", &z, v)
	}
}

func TestSelectSwap(t *testing.T) {
	a, b := Element{1, 2, 3}, Element{4, 5, 6}
	x, y := a, b
	Swap(&x, &y, 0)
	if x != a || y != b {
		t.Fatal("swap 0")
	}
	Swap(&x, &y, 1)
	if x != b || y != a {
		t.Fatal("swap 1")
	}
	var z Element
	if *z.Select(&a, &b, 1) != a || *z.Select(&a, &b, 0) != b {
		t.Fatal("select")
	}
}
