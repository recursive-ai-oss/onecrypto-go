package poly1305

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"testing"
)

// The vectors reach the carries and the final reduction that random input
// practically never does.
func TestPoly1305RFC8439(t *testing.T) {
	f, err := os.Open("testdata/rfc8439-poly1305.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	count := 0
	for s := bufio.NewScanner(f); s.Scan(); {
		if strings.HasPrefix(s.Text(), "#") {
			continue
		}
		var v [][]byte
		for _, field := range strings.Fields(s.Text()) {
			b, err := hex.DecodeString(field)
			if err != nil {
				t.Fatal(err)
			}
			v = append(v, b)
		}
		var p State
		p.Init((*[32]byte)(append(bytes.Clone(v[0]), v[1]...)))
		p.Update(v[2])
		var tag [16]byte
		p.Sum(&tag)
		if !bytes.Equal(tag[:], v[3]) {
			t.Errorf("vector %d: tag %x, want %x", count+5, tag, v[3])
		}
		count++
	}
	if count != 7 {
		t.Fatalf("%d vectors", count)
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
		state := State{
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
		state.Update(msg)
		if state.h2 > 4 {
			t.Fatalf("case %d: h2 = %d", n, state.h2)
		}
		state.Sum(&got)
		if got != want {
			t.Fatalf("case %d: got %x, want %x", n, got, want)
		}
	}
}
