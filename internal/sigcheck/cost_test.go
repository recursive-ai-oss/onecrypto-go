package sigcheck

import (
	"crypto/ed25519"
	"crypto/rsa"
	"math/big"
	"testing"
)

func TestCost(t *testing.T) {
	for _, c := range []struct{ bits, e, want int }{
		{2048, 65537, 1}, {3072, 65537, 1}, {4096, 65537, 1}, {4096, 3, 1},
		{8192, 65537, 4}, {16384, 65537, 16}, {16384, 3, 2},
		{4096, 1<<31 - 1, 4}, {8192, 1<<31 - 1, 15}, {16384, 1<<31 - 1, 57},
	} {
		n := new(big.Int).Lsh(big.NewInt(1), uint(c.bits-1))
		if got := Cost(&rsa.PublicKey{N: n, E: c.e}); got != c.want {
			t.Errorf("Cost(%d bits, e %d) = %d, want %d", c.bits, c.e, got, c.want)
		}
	}
	if got := Cost(ed25519.PublicKey(nil)); got != 1 {
		t.Errorf("Cost(Ed25519) = %d", got)
	}
}
