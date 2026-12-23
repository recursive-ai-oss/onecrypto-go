package poly1305_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/poly1305"
)

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// Every vector in pieces of several sizes, and every altered tag refused.
func TestVectors(t *testing.T) {
	var vectors []struct{ Name, Key, Message, Tag string }
	b, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) < 20 {
		t.Fatalf("%d vectors", len(vectors))
	}
	for _, v := range vectors {
		key, msg, tag := unhex(v.Key), unhex(v.Message), unhex(v.Tag)
		write := func(piece int) *poly1305.MAC {
			m, err := poly1305.New(key)
			if err != nil {
				t.Fatal(err)
			}
			for p := msg; len(p) > 0; {
				n := min(piece, len(p))
				m.Write(p[:n])
				p = p[n:]
			}
			return m
		}
		for _, piece := range []int{len(msg) + 1, 1, 15, 16, 17} {
			m := write(piece)
			if got := m.Sum(nil); !bytes.Equal(got, tag) {
				t.Errorf("%s in pieces of %d: %x", v.Name, piece, got)
			}
			if !m.Verify(tag) {
				t.Errorf("%s: tag refused", v.Name)
			}
		}
		for i := range tag {
			bad := bytes.Clone(tag)
			bad[i] ^= 0x80
			if write(64).Verify(bad) {
				t.Errorf("%s: altered byte %d accepted", v.Name, i)
			}
		}
		for _, bad := range [][]byte{nil, tag[:15], append(bytes.Clone(tag), 0)} {
			if write(64).Verify(bad) {
				t.Errorf("%s: tag of %d bytes accepted", v.Name, len(bad))
			}
		}
	}
}

func TestMisuse(t *testing.T) {
	for _, n := range []int{0, 16, 31, 33} {
		if _, err := poly1305.New(make([]byte, n)); !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("%d bytes: %v", n, err)
		}
	}
	m, _ := poly1305.New(make([]byte, 32))
	m.Sum(nil)
	defer func() {
		if recover() == nil {
			t.Error("a second message was accepted under one key")
		}
	}()
	m.Write([]byte("x"))
}

func Example() {
	// The key is used for one message only.
	key := []byte("this is 32-byte key for Poly1305")
	m, err := poly1305.New(key)
	if err != nil {
		panic(err)
	}
	m.Write([]byte("Hello world!"))
	fmt.Printf("%x\n", m.Sum(nil))
	// Output: a6f745008f81c916a20dcc74eef2b2f0
}

// Parts give the tag of the whole.
func FuzzMAC(f *testing.F) {
	f.Add(make([]byte, 32), []byte("0123456789abcdefg"), 3)
	f.Add(make([]byte, 31), []byte{}, 0)
	f.Fuzz(func(t *testing.T, key, msg []byte, cut int) {
		a, err := poly1305.New(key)
		if err != nil {
			return
		}
		b, _ := poly1305.New(key)
		cut = int(uint(cut) % uint(len(msg)+1))
		a.Write(msg)
		b.Write(msg[:cut])
		b.Write(msg[cut:])
		if !b.Verify(a.Sum(nil)) {
			t.Fatal("parts differ from the whole")
		}
	})
}

// An authenticator without a key must not accept a tag.
func TestZeroValue(t *testing.T) {
	for name, use := range map[string]func(m *poly1305.MAC){
		"Write":  func(m *poly1305.MAC) { m.Write([]byte("forged")) },
		"Sum":    func(m *poly1305.MAC) { m.Sum(nil) },
		"Verify": func(m *poly1305.MAC) { m.Verify(make([]byte, poly1305.TagSize)) },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s did not panic", name)
				}
			}()
			use(new(poly1305.MAC))
		}()
	}
}
