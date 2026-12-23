package blake2b

import (
	"bytes"
	"encoding/binary"
	"math/bits"
	"math/rand/v2"
	"testing"
)

// RFC 7693 2.7: the message schedule; rounds 10 and 11 repeat rows 0 and 1.
var sigma = [10][16]int{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
	{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
	{11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
	{7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
	{9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
	{2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
	{12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
	{13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
	{6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
	{10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
}

// refCompress is F of RFC 7693 3.2 as the specification writes it.
func refCompress(h *[8]uint64, block *[BlockSize]byte, t [2]uint64, last bool) {
	var m, v [16]uint64
	for i := range m {
		m[i] = binary.LittleEndian.Uint64(block[8*i:])
	}
	copy(v[:8], h[:])
	copy(v[8:], iv[:])
	v[12] ^= t[0]
	v[13] ^= t[1]
	if last {
		v[14] = ^v[14]
	}
	mix := func(a, b, c, d int, x, y uint64) {
		v[a] += v[b] + x
		v[d] = bits.RotateLeft64(v[d]^v[a], -32)
		v[c] += v[d]
		v[b] = bits.RotateLeft64(v[b]^v[c], -24)
		v[a] += v[b] + y
		v[d] = bits.RotateLeft64(v[d]^v[a], -16)
		v[c] += v[d]
		v[b] = bits.RotateLeft64(v[b]^v[c], -63)
	}
	for i := range 12 {
		s := &sigma[i%10]
		mix(0, 4, 8, 12, m[s[0]], m[s[1]])
		mix(1, 5, 9, 13, m[s[2]], m[s[3]])
		mix(2, 6, 10, 14, m[s[4]], m[s[5]])
		mix(3, 7, 11, 15, m[s[6]], m[s[7]])
		mix(0, 5, 10, 15, m[s[8]], m[s[9]])
		mix(1, 6, 11, 12, m[s[10]], m[s[11]])
		mix(2, 7, 8, 13, m[s[12]], m[s[13]])
		mix(3, 4, 9, 14, m[s[14]], m[s[15]])
	}
	for i := range h {
		h[i] ^= v[i] ^ v[i+8]
	}
}

func TestCompressAgainstReference(t *testing.T) {
	r := rand.NewChaCha8([32]byte{1})
	for n := range 4000 {
		var h [8]uint64
		var block [BlockSize]byte
		r.Read(block[:])
		for i := range h {
			h[i] = r.Uint64()
		}
		count := [2]uint64{r.Uint64(), r.Uint64()}
		switch n {
		case 0:
			h, block, count = [8]uint64{}, [BlockSize]byte{}, [2]uint64{}
		case 1:
			h = [8]uint64{^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0)}
			block = [BlockSize]byte(bytes.Repeat([]byte{0xff}, BlockSize))
			count = [2]uint64{^uint64(0), ^uint64(0)}
		}
		want := h
		refCompress(&want, &block, count, n&1 == 1)
		compress(&h, &block, count, n&1 == 1)
		if h != want {
			t.Fatalf("case %d: got %x, want %x", n, h, want)
		}
	}
}

// Every split of an input into two or three writes, around the block boundaries,
// gives the hash of the whole.
func TestWriteSplits(t *testing.T) {
	in := selftestSeq(5*BlockSize+3, 9)
	marks := []int{0, 1, 127, 128, 129, 255, 256, 257, 383, 384, 385, len(in)}
	for _, key := range [][]byte{nil, []byte("key")} {
		for _, n := range marks {
			h := New(64, key)
			for i := range n {
				h.Write(in[i : i+1])
			}
			want := h.Sum(nil)
			for _, a := range marks {
				for _, b := range marks {
					if a > b || b > n {
						continue
					}
					h.Reset()
					h.Write(in[:a])
					h.Write(in[a:b])
					h.Write(in[b:n])
					if got := h.Sum(nil); !bytes.Equal(got, want) {
						t.Fatalf("length %d split at %d and %d: got %x", n, a, b, got)
					}
				}
			}
		}
	}
}
