package argon2

import (
	"math/bits"
	"math/rand/v2"
	"testing"
)

// refCompress is G of RFC 9106 3.5 as the specification writes it.
func refCompress(out, x, y *block, xor bool) {
	var r, q block
	for i := range r {
		r[i] = x[i] ^ y[i]
	}
	q = r
	mix := func(a, b, c, d int) {
		gb := func(a, b uint64) uint64 { return a + b + 2*uint64(uint32(a))*uint64(uint32(b)) }
		q[a] = gb(q[a], q[b])
		q[d] = bits.RotateLeft64(q[d]^q[a], -32)
		q[c] = gb(q[c], q[d])
		q[b] = bits.RotateLeft64(q[b]^q[c], -24)
		q[a] = gb(q[a], q[b])
		q[d] = bits.RotateLeft64(q[d]^q[a], -16)
		q[c] = gb(q[c], q[d])
		q[b] = bits.RotateLeft64(q[b]^q[c], -63)
	}
	permute := func(v [16]int) {
		for i := range 4 {
			mix(v[i], v[4+i], v[8+i], v[12+i])
		}
		for i := range 4 {
			mix(v[i], v[4+(i+1)%4], v[8+(i+2)%4], v[12+(i+3)%4])
		}
	}
	for row := range 8 {
		var v [16]int
		for i := range v {
			v[i] = 16*row + i
		}
		permute(v)
	}
	for col := range 8 {
		var v [16]int
		for i := range v {
			v[i] = 16*(i/2) + 2*col + i%2
		}
		permute(v)
	}
	for i := range out {
		if xor {
			out[i] ^= r[i] ^ q[i]
		} else {
			out[i] = r[i] ^ q[i]
		}
	}
}

// The output may be either input, or both inputs may be one block.
func TestCompressAgainstReference(t *testing.T) {
	rnd := rand.New(rand.NewPCG(1, 2))
	fill := func(b *block, n int) {
		for i := range b {
			switch n {
			case 0:
				b[i] = 0
			case 1:
				b[i] = ^uint64(0)
			default:
				b[i] = rnd.Uint64()
			}
		}
	}
	for n := range 300 {
		var start [3]block // out, x, y
		for i := range start {
			fill(&start[i], n)
		}
		for _, xor := range []bool{false, true} {
			for _, at := range [][3]int{{0, 1, 2}, {1, 1, 2}, {2, 1, 2}, {0, 1, 1}} {
				got, want := start, start
				var work block
				fill(&work, 2)
				compress(&got[at[0]], &got[at[1]], &got[at[2]], &work, xor)
				refCompress(&want[at[0]], &want[at[1]], &want[at[2]], xor)
				if got != want {
					t.Fatalf("case %d, xor %v, blocks %v: differs", n, xor, at)
				}
			}
		}
	}
}
