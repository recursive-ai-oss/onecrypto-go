package umac

import (
	"encoding/binary"
	"math/big"
	"math/rand/v2"
	"testing"
)

// The polynomial steps at the limits of their partial reductions, against the
// definition in RFC 4418 5.3.2.
func TestPolyAgainstBig(t *testing.T) {
	rnd := rand.New(rand.NewPCG(5, 6))
	word := func() uint64 {
		switch rnd.IntN(6) {
		case 0:
			return 0
		case 1:
			return ^uint64(0)
		case 2:
			return ^uint64(0) - rnd.Uint64N(200)
		case 3:
			return 0xffffffff00000000 - rnd.Uint64N(2)
		}
		return rnd.Uint64()
	}
	num := func(words ...uint64) *big.Int {
		x := new(big.Int)
		for _, w := range words {
			x.Lsh(x, 64).Or(x, new(big.Int).SetUint64(w))
		}
		return x
	}
	one := big.NewInt(1)
	pow := func(n uint) *big.Int { return new(big.Int).Lsh(one, n) }
	p64 := new(big.Int).Sub(pow(64), big.NewInt(p64Offset))
	p128 := new(big.Int).Sub(pow(128), big.NewInt(p128Off))
	step := func(k, y, m, p, bound, offset *big.Int) *big.Int {
		add := func(y, m *big.Int) *big.Int {
			r := new(big.Int).Mul(k, y)
			return r.Add(r, m).Mod(r, p)
		}
		if m.Cmp(bound) >= 0 {
			return add(add(y, new(big.Int).Sub(p, one)), new(big.Int).Sub(m, offset))
		}
		return add(y, m)
	}
	const mask = 0x01ffffff01ffffff
	for n := range 100000 {
		k, y, m := word()&mask, word()%(^uint64(0)-p64Offset+1), word()
		want := step(num(k), num(y), num(m), p64, new(big.Int).Sub(pow(64), pow(32)), big.NewInt(p64Offset))
		if got := poly64(k, y, m); got != want.Uint64() {
			t.Fatalf("64, case %d: poly64(%#x, %#x, %#x) = %#x, want %v", n, k, y, m, got, want)
		}

		kk := [2]uint64{word() & mask, word() & mask}
		yy := [2]uint64{word(), word()}
		if yy[0] == ^uint64(0) {
			yy[1] %= ^uint64(0) - p128Off + 1
		}
		mm := [2]uint64{word(), word()}
		want = step(num(kk[0], kk[1]), num(yy[0], yy[1]), num(mm[0], mm[1]), p128,
			new(big.Int).Sub(pow(128), pow(96)), big.NewInt(p128Off))
		got := poly128(kk, yy, mm)
		if num(got[0], got[1]).Cmp(want) != 0 {
			t.Fatalf("128, case %d: poly128(%#x, %#x, %#x) = %#x, want %x", n, kk, yy, mm, got, want)
		}
	}
	p := new(big.Int).SetUint64(p36)
	for _, x := range []uint64{0, p36 - 1, p36, p36 + 4, 1<<36 - 1, 1 << 36, ^uint64(0), binary.BigEndian.Uint64([]byte("12345678"))} {
		for d := range uint64(3) {
			v := x - d
			if got, want := mod36(v), new(big.Int).Mod(new(big.Int).SetUint64(v), p).Uint64(); got != want {
				t.Errorf("mod36(%#x) = %#x, want %#x", v, got, want)
			}
		}
	}
}
