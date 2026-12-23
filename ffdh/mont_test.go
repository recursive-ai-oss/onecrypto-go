package ffdh

import (
	"bytes"
	"math/big"
	"math/rand/v2"
	"testing"
)

// The exponentiation against math/big, for moduli of every word count up to a
// few and the sizes of real groups, with values near the modulus.
func TestExpAgainstBig(t *testing.T) {
	rnd := rand.NewChaCha8([32]byte{1})
	sizes := []int{1, 2, 7, 8, 9, 16, 17, 33, 128, 256, 384}
	for _, size := range sizes {
		for i := range 6 {
			p := make([]byte, size)
			rnd.Read(p)
			if i%2 == 0 {
				p = bytes.Repeat([]byte{0xff}, size)
				p[size-1] -= byte(2 * i)
			}
			p[0] |= 1
			p[size-1] |= 1
			if size == 1 && p[0] < 3 {
				p[0] = 251
			}
			bp := new(big.Int).SetBytes(p)
			b := new(big.Int)
			raw := make([]byte, size+8)
			rnd.Read(raw)
			b.SetBytes(raw).Mod(b, bp)
			if i >= 4 {
				b.Sub(bp, big.NewInt(int64(i-3)))
			}
			e := make([]byte, 1+i*7)
			rnd.Read(e)
			m := newModulus(p)
			base := make([]uint64, len(m.m))
			setBytes(base, b.Bytes())
			got := make([]byte, size)
			toBytes(got, m.exp(base, e))
			want := new(big.Int).Exp(b, new(big.Int).SetBytes(e), bp).FillBytes(make([]byte, size))
			if !bytes.Equal(got, want) {
				t.Fatalf("size %d, case %d: %x, want %x", size, i, got, want)
			}
		}
	}
}
