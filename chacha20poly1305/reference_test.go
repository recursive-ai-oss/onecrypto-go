package chacha20poly1305

import (
	"bytes"
	"encoding/binary"
	"math/big"
	"math/rand/v2"
	"slices"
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
	var key [KeySize]byte
	nonce := make([]byte, NonceSize)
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
		s := newState(&key, nonce)
		s.in[12] = counter
		dst := make([]byte, 7-off+n+1)[7-off:]
		s.xorKeyStream(dst[:n], src)
		if !bytes.Equal(dst[:n], want) || dst[n] != 0 {
			t.Fatalf("length %d: differs", n)
		}
		if got := s.in[12]; got != counter+uint32((n+63)/64) {
			t.Fatalf("length %d: counter %d", n, got)
		}
		s.in[12] = counter
		s.xorKeyStream(src, src)
		if !bytes.Equal(src, want) {
			t.Fatalf("length %d in place: differs", n)
		}
	}
}

// Accumulators and multipliers at the limits of the partial reduction, against
// the definition in RFC 8439 2.5.
func TestPoly1305AgainstBig(t *testing.T) {
	rnd := rand.New(rand.NewPCG(3, 4))
	le := func(words ...uint64) *big.Int {
		x := new(big.Int)
		for _, w := range slices.Backward(words) {
			x.Lsh(x, 64).Or(x, new(big.Int).SetUint64(w))
		}
		return x
	}
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 130), big.NewInt(5))
	word := func() uint64 {
		switch rnd.IntN(4) {
		case 0:
			return 0
		case 1:
			return ^uint64(0)
		}
		return rnd.Uint64()
	}
	for n := range 20000 {
		state := poly1305{
			h0: word(), h1: word(), h2: rnd.Uint64N(5),
			r0: word() & 0x0ffffffc0fffffff, r1: word() & 0x0ffffffc0ffffffc,
			s0: word(), s1: word(),
		}
		msg := make([]byte, 16*rnd.IntN(5))
		for i := 0; i < len(msg); i += 8 {
			binary.LittleEndian.PutUint64(msg[i:], word())
		}
		h, r := le(state.h0, state.h1, state.h2), le(state.r0, state.r1)
		for m := msg; len(m) > 0; m = m[16:] {
			h.Add(h, le(binary.LittleEndian.Uint64(m), binary.LittleEndian.Uint64(m[8:]), 1))
			h.Mul(h, r).Mod(h, p)
		}
		h.Mod(h, p).Add(h, le(state.s0, state.s1))
		h.Mod(h, new(big.Int).Lsh(big.NewInt(1), 128))
		var want, got [16]byte
		h.FillBytes(want[:])
		slices.Reverse(want[:])
		state.update(msg)
		if state.h2 > 4 {
			t.Fatalf("case %d: h2 = %d", n, state.h2)
		}
		state.sum(&got)
		if got != want {
			t.Fatalf("case %d: got %x, want %x", n, got, want)
		}
	}
}
