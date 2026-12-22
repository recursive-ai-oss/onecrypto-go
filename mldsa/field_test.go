package mldsa

import (
	"bytes"
	"testing"
)

func TestMulAgainstDivision(t *testing.T) {
	check := func(a, b uint32) {
		if got, want := mul(a, b), uint32(uint64(a)*uint64(b)%q); got != want {
			t.Fatalf("mul(%d, %d) = %d, want %d", a, b, got, want)
		}
	}
	for a := uint32(q - 2000); a < q; a++ {
		for b := uint32(q - 2000); b < q; b++ {
			check(a, b)
		}
	}
	for i := uint32(0); i < 4<<20; i++ {
		check(i*2654435761%q, (i*40503+7)%q)
	}
}

// TestDecompose checks every input against Algorithm 36 written with division.
func TestDecompose(t *testing.T) {
	for _, g := range []rounding{newRounding(44), newRounding(16)} {
		alpha := int64(2 * g.gamma2)
		for r := int64(0); r < q; r++ {
			r0 := r % alpha
			if r0 > alpha/2 {
				r0 -= alpha
			}
			r1 := (r - r0) / alpha
			if r-r0 == q-1 {
				r1, r0 = 0, r0-1
			}
			got1, got0 := g.decompose(uint32(r))
			if int64(got1) != r1 || int64(got0) != (r0+q)%q {
				t.Fatalf("decompose(%d) = %d, %d, want %d, %d", r, got1, got0, r1, r0)
			}
		}
	}
}

func FuzzHint(f *testing.F) {
	f.Add(make([]byte, 84))
	f.Fuzz(func(t *testing.T, y []byte) {
		const k, omega = 4, 80
		if len(y) != omega+k {
			return
		}
		h := make([]poly, k)
		if unpackHint(h, y, omega) && !bytes.Equal(packHint(nil, h, omega), y) {
			t.Fatal("an accepted hint has another encoding")
		}
	})
}
