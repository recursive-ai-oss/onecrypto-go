package mlkemcore

import "testing"

func TestReduceAgainstDivision(t *testing.T) {
	for x := uint32(0); x < 2*q*q; x++ {
		if got := reduce(x); uint32(got) != x%q {
			t.Fatalf("reduce(%d) = %d", x, got)
		}
	}
}

// TestCompress checks every input against the rounding written with division.
func TestCompress(t *testing.T) {
	for d := uint(1); d < 12; d++ {
		for x := range uint32(q) {
			want := ((x<<d)*2 + q) / (2 * q) % (1 << d)
			if got := compress(uint16(x), d); uint32(got) != want {
				t.Fatalf("compress(%d, %d) = %d, want %d", x, d, got, want)
			}
		}
	}
}
