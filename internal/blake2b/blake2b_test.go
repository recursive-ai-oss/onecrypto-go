package blake2b

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// RFC 7693 appendix A.
func TestRFC7693ABC(t *testing.T) {
	h := New(64, nil)
	h.Write([]byte("abc"))
	const want = "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1" +
		"7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		t.Fatalf("got %s", got)
	}
}

// selftestSeq is selftest_seq of RFC 7693 appendix E.
func selftestSeq(n int, seed uint32) []byte {
	out := make([]byte, n)
	a, b := 0xDEAD4BAD*seed, uint32(1)
	for i := range out {
		s := a + b
		a, b = b, s
		out[i] = byte(s >> 24)
	}
	return out
}

// RFC 7693 appendix E: keyed and unkeyed hashes over several digest and input
// lengths, hashed together.
func TestRFC7693SelfTest(t *testing.T) {
	want, _ := hex.DecodeString("c23a7800d98123bd10f506c61e29da5603d763b8bbad2e737f5e765a7bccd475")
	all := New(32, nil)
	for _, outLen := range []int{20, 32, 48, 64} {
		for _, inLen := range []int{0, 3, 128, 129, 255, 1024} {
			in := selftestSeq(inLen, uint32(inLen))
			h := New(outLen, nil)
			h.Write(in)
			all.Write(h.Sum(nil))

			h = New(outLen, selftestSeq(outLen, uint32(outLen)))
			h.Write(in)
			all.Write(h.Sum(nil))
		}
	}
	if got := all.Sum(nil); !bytes.Equal(got, want) {
		t.Fatalf("got %x", got)
	}
}

func TestSplitWritesAndReset(t *testing.T) {
	in := selftestSeq(1000, 7)
	for _, key := range [][]byte{nil, []byte("key")} {
		h := New(64, key)
		h.Write(in)
		want := h.Sum(nil)
		for _, step := range []int{1, 127, 128, 129} {
			h.Reset()
			for p := in; len(p) > 0; {
				n := min(step, len(p))
				h.Write(p[:n])
				h.Sum(nil) // must not disturb the state
				p = p[n:]
			}
			if got := h.Sum(nil); !bytes.Equal(got, want) {
				t.Fatalf("step %d, key %q: got %x", step, key, got)
			}
		}
	}
}
