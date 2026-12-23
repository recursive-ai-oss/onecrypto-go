package chacha20_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/chacha20"
)

type vector struct {
	Name, Key, Nonce, Input, Output string
	Counter                         uint64
}

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func vectors(t testing.TB) (v []vector) {
	b, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if len(v) < 15 {
		t.Fatalf("%d vectors", len(v))
	}
	return v
}

// Every vector whole, in place, and in pieces of every small size.
func TestVectors(t *testing.T) {
	for _, v := range vectors(t) {
		c, err := chacha20.NewCipher(unhex(v.Key), unhex(v.Nonce))
		if err != nil {
			t.Fatal(err)
		}
		in, want := unhex(v.Input), unhex(v.Output)
		for _, piece := range []int{len(in), 1, 7, 63, 64, 65, 128} {
			c.SetCounter(v.Counter)
			got := bytes.Clone(in)
			for p := got; len(p) > 0; {
				n := min(piece, len(p))
				c.XORKeyStream(p[:n], p[:n])
				p = p[n:]
			}
			if !bytes.Equal(got, want) {
				t.Errorf("%s in pieces of %d: %x", v.Name, piece, got)
			}
		}
	}
}

func TestSetNonce(t *testing.T) {
	for _, size := range []int{chacha20.NonceSizeOriginal, chacha20.NonceSize} {
		key, nonce := make([]byte, 32), bytes.Repeat([]byte{7}, size)
		fresh, _ := chacha20.NewCipher(key, nonce)
		reused, _ := chacha20.NewCipher(key, make([]byte, size))
		reused.XORKeyStream(make([]byte, 5), make([]byte, 5))
		reused.SetNonce(nonce)
		a, b := make([]byte, 200), make([]byte, 200)
		fresh.XORKeyStream(a, a)
		reused.XORKeyStream(b, b)
		if !bytes.Equal(a, b) {
			t.Errorf("%d-byte nonce: a reset cipher differs", size)
		}
	}
}

// The keystream ends with the counter: it never starts again.
func TestExhaustion(t *testing.T) {
	for _, size := range []int{chacha20.NonceSizeOriginal, chacha20.NonceSize} {
		c, _ := chacha20.NewCipher(make([]byte, 32), make([]byte, size))
		last := uint64(1<<32 - 1)
		if size == chacha20.NonceSizeOriginal {
			last = 1<<64 - 1
		}
		c.SetCounter(last)
		out := bytes.Repeat([]byte{9}, 65)
		mustPanic(t, "past the end", func() { c.XORKeyStream(out, make([]byte, 65)) })
		if out[0] != 9 {
			t.Error("output written before the panic")
		}
		c.XORKeyStream(out[:10], out[:10])
		c.XORKeyStream(out[:54], out[:54]) // the rest of the last block
		mustPanic(t, "after the end", func() { c.XORKeyStream(out[:1], out[:1]) })
	}
	c, _ := chacha20.NewCipher(make([]byte, 32), make([]byte, 12))
	mustPanic(t, "counter too large", func() { c.SetCounter(1 << 32) })
}

func TestMisuse(t *testing.T) {
	for _, n := range [][2]int{{31, 12}, {33, 12}, {32, 0}, {32, 7}, {32, 16}, {32, 24}} {
		if _, err := chacha20.NewCipher(make([]byte, n[0]), make([]byte, n[1])); !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("key %d, nonce %d: %v", n[0], n[1], err)
		}
	}
	c, _ := chacha20.NewCipher(make([]byte, 32), make([]byte, 12))
	buf := make([]byte, 100)
	mustPanic(t, "short output", func() { c.XORKeyStream(buf[:1], buf[:2]) })
	mustPanic(t, "overlap", func() { c.XORKeyStream(buf[1:], buf[:99]) })
	mustPanic(t, "nonce of another length", func() { c.SetNonce(make([]byte, 8)) })
	key := bytes.Repeat([]byte{0x5a}, 32)
	c, _ = chacha20.NewCipher(key, make([]byte, 12))
	if s := fmt.Sprintf("%v %+v %#v %s", c, *c, *c, c); bytes.Contains([]byte(s), []byte("1515870810")) {
		t.Errorf("formatting shows the key: %s", s)
	}
}

func mustPanic(t *testing.T, what string, f func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Errorf("%s: no panic", what)
		}
	}()
	f()
}

// Any way of cutting a message gives the keystream of one call.
func FuzzCipher(f *testing.F) {
	f.Add(make([]byte, 32), make([]byte, 12), uint64(0), 1, 200)
	f.Add(make([]byte, 32), make([]byte, 8), uint64(1<<32-1), 63, 300)
	f.Add(make([]byte, 5), make([]byte, 3), uint64(1<<64-2), 64, 10)
	f.Fuzz(func(t *testing.T, key, nonce []byte, counter uint64, first, n int) {
		c, err := chacha20.NewCipher(key, nonce)
		if err != nil {
			return
		}
		n = int(uint(n) % 1000)
		first = int(uint(first) % uint(n+1))
		if len(nonce) == 12 {
			counter %= 1<<32 - 32
		} else {
			counter = min(counter, 1<<64-33)
		}
		a, b := make([]byte, n), make([]byte, n)
		c.SetCounter(counter)
		c.XORKeyStream(a, a)
		c.SetCounter(counter)
		c.XORKeyStream(b[:first], b[:first])
		c.XORKeyStream(b[first:], b[first:])
		if !bytes.Equal(a, b) {
			t.Fatal("pieces differ from one call")
		}
	})
}

// A cipher without a key must not pass data through.
func TestZeroValue(t *testing.T) {
	for name, use := range map[string]func(m *chacha20.Cipher){
		"XORKeyStream": func(c *chacha20.Cipher) {
			dst := make([]byte, 9)
			defer func() {
				if !bytes.Equal(dst, make([]byte, 9)) {
					t.Error("output written")
				}
			}()
			c.XORKeyStream(dst, []byte("plaintext"))
		},
		"empty":      func(c *chacha20.Cipher) { c.XORKeyStream(nil, nil) },
		"SetNonce":   func(c *chacha20.Cipher) { c.SetNonce(make([]byte, chacha20.NonceSize)) },
		"SetCounter": func(c *chacha20.Cipher) { c.SetCounter(1) },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s did not panic", name)
				}
			}()
			use(new(chacha20.Cipher))
		}()
	}
}
