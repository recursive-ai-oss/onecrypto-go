package blowfish

import (
	"math/big"
	"testing"
)

// The subkey tables are the fractional part of pi, so compute it and compare.
func TestTablesArePi(t *testing.T) {
	const words = len(initP) + 4*256
	const guard = 64
	bits := uint(words*32 + guard)
	arctanInv := func(x int64) *big.Int {
		term := new(big.Int).Quo(new(big.Int).Lsh(big.NewInt(1), bits), big.NewInt(x))
		sum := new(big.Int).Set(term)
		square := big.NewInt(x * x)
		q := new(big.Int)
		for n := int64(3); term.Sign() != 0; n += 2 {
			term.Quo(term, square)
			q.Quo(term, big.NewInt(n))
			if n%4 == 3 {
				sum.Sub(sum, q)
			} else {
				sum.Add(sum, q)
			}
		}
		return sum
	}
	// Machin: pi = 16 atan(1/5) - 4 atan(1/239).
	pi := new(big.Int).Lsh(arctanInv(5), 4)
	pi.Sub(pi, new(big.Int).Lsh(arctanInv(239), 2))
	pi.Sub(pi, new(big.Int).Lsh(big.NewInt(3), bits))
	pi.Rsh(pi, guard)

	var table []uint32
	table = append(table, initP[:]...)
	for _, s := range initS {
		table = append(table, s[:]...)
	}
	for i, got := range table {
		word := new(big.Int).Rsh(pi, uint(32*(words-1-i)))
		if want := uint32(word.Uint64()); got != want {
			t.Fatalf("word %d is %08x, want %08x", i, got, want)
		}
	}
}
