package chacha

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"testing"
)

// refKeyStream is the block function of RFC 8439 2.3 as the specification
// writes it.
func refKeyStream(key, nonce []byte, counter uint32, n int) []byte {
	var in [16]uint32
	for i, w := range []uint32{0x61707865, 0x3320646e, 0x79622d32, 0x6b206574} {
		in[i] = w
	}
	for i := range 8 {
		in[4+i] = binary.LittleEndian.Uint32(key[4*i:])
	}
	for i := range 3 {
		in[13+i] = binary.LittleEndian.Uint32(nonce[4*i:])
	}
	var out []byte
	for ; len(out) < n; counter++ {
		in[12] = counter
		x := in
		for i := range 80 {
			q := [8][4]int{{0, 4, 8, 12}, {1, 5, 9, 13}, {2, 6, 10, 14}, {3, 7, 11, 15},
				{0, 5, 10, 15}, {1, 6, 11, 12}, {2, 7, 8, 13}, {3, 4, 9, 14}}[i%8]
			x[q[0]], x[q[1]], x[q[2]], x[q[3]] = quarterRound(x[q[0]], x[q[1]], x[q[2]], x[q[3]])
		}
		for i := range x {
			out = binary.LittleEndian.AppendUint32(out, x[i]+in[i])
		}
	}
	return out[:n]
}

// All lengths around the block boundaries, at every alignment, in place and
// not, and with a counter that wraps.
func TestKeyStreamAgainstReference(t *testing.T) {
	rnd := rand.NewChaCha8([32]byte{2})
	var key [32]byte
	nonce := make([]byte, 12)
	for n := range 330 {
		rnd.Read(key[:])
		rnd.Read(nonce)
		counter := []uint32{0, 1, 1<<32 - 2}[n%3]
		off := n % 8
		src := make([]byte, off+n)
		rnd.Read(src)
		src = src[off:]
		want := refKeyStream(key[:], nonce, counter, n)
		for i := range want {
			want[i] ^= src[i]
		}
		s := New(&key, nonce)
		s.In[12] = counter
		dst := make([]byte, 7-off+n+1)[7-off:]
		s.XORKeyStream(dst[:n], src)
		if !bytes.Equal(dst[:n], want) || dst[n] != 0 {
			t.Fatalf("length %d: differs", n)
		}
		if got := s.In[12]; got != counter+uint32((n+63)/64) {
			t.Fatalf("length %d: counter %d", n, got)
		}
		s.In[12] = counter
		s.XORKeyStream(src, src)
		if !bytes.Equal(src, want) {
			t.Fatalf("length %d in place: differs", n)
		}
	}
}
