package umac_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/umac"
)

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// Each vector whole and in pieces that straddle the chunk boundaries. The
// longest reach the 128-bit polynomial of the second layer. One MAC serves all
// messages of a key and tag size.
func TestVectors(t *testing.T) {
	var vectors []struct {
		Name, Key, Nonce, Unit, Tag string
		Count                       int
	}
	b, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) < 26 {
		t.Fatalf("%d vectors", len(vectors))
	}
	macs := map[string]*umac.MAC{}
	for _, v := range vectors {
		msg := bytes.Repeat(unhex(v.Unit), v.Count)
		tag, nonce := unhex(v.Tag), unhex(v.Nonce)
		id := fmt.Sprint(v.Key, len(tag))
		m := macs[id]
		if m == nil {
			if m, err = umac.New(unhex(v.Key), len(tag)); err != nil {
				t.Fatal(err)
			}
			macs[id] = m
		}
		for _, piece := range []int{len(msg) + 1, 4096, 1025, 1023} {
			for p := msg; len(p) > 0; {
				n := min(piece, len(p))
				m.Write(p[:n])
				p = p[n:]
			}
			if got := m.Sum(nil, nonce); !bytes.Equal(got, tag) {
				t.Errorf("%s in pieces of %d: %x, want %x", v.Name, piece, got, tag)
			}
		}
		m.Write(msg)
		if !m.Verify(nonce, tag) {
			t.Errorf("%s: tag refused", v.Name)
		}
		for i := range tag {
			bad := bytes.Clone(tag)
			bad[i] ^= 1
			m.Write(msg)
			if m.Verify(nonce, bad) {
				t.Errorf("%s: altered byte %d accepted", v.Name, i)
			}
		}
		m.Write(msg)
		if m.Verify(nonce, tag[:len(tag)-1]) {
			t.Errorf("%s: short tag accepted", v.Name)
		}
	}
}

// Reset drops a message that was begun, at any length.
func TestReset(t *testing.T) {
	m, err := umac.New64(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	want := m.Sum(nil, []byte{1})
	for _, n := range []int{1, 1024, 1025, 5000} {
		m.Write(make([]byte, n))
		m.Reset()
		if got := m.Sum(nil, []byte{1}); !bytes.Equal(got, want) {
			t.Errorf("after %d bytes and Reset: %x", n, got)
		}
	}
}

func TestMisuse(t *testing.T) {
	for _, c := range [][2]int{{15, 8}, {24, 8}, {32, 8}, {16, 0}, {16, 2}, {16, 6}, {16, 20}} {
		if _, err := umac.New(make([]byte, c[0]), c[1]); !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("key %d, tag %d: %v", c[0], c[1], err)
		}
	}
	m, _ := umac.New128(make([]byte, 16))
	for _, n := range []int{0, 17} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("nonce of %d bytes: no panic", n)
				}
			}()
			m.Sum(nil, make([]byte, n))
		}()
	}
	if m.TagSize() != 16 {
		t.Error(m.TagSize())
	}
}

func Example() {
	m, err := umac.New64([]byte("abcdefghijklmnop"))
	if err != nil {
		panic(err)
	}
	m.Write([]byte("abc"))
	// The nonce is never used for another message under this key.
	fmt.Printf("%x\n", m.Sum(nil, []byte("bcdefghi")))
	// Output: d4d7b9f6bd4fbfcf
}

// Parts give the tag of the whole.
func FuzzMAC(f *testing.F) {
	f.Add(make([]byte, 16), []byte{1}, []byte("abc"), 1, 8, 1)
	f.Add(make([]byte, 16), make([]byte, 16), make([]byte, 700), 1000, 16, 4)
	f.Fuzz(func(t *testing.T, key, nonce, unit []byte, cut, size, repeat int) {
		m, err := umac.New(key, size)
		if err != nil || len(nonce) < 1 || len(nonce) > 16 {
			return
		}
		msg := bytes.Repeat(unit, int(uint(repeat)%8))
		cut = int(uint(cut) % uint(len(msg)+1))
		m.Write(msg)
		tag := m.Sum(nil, nonce)
		m.Write(msg[:cut])
		m.Write(msg[cut:])
		if !m.Verify(nonce, tag) {
			t.Fatal("parts differ from the whole")
		}
	})
}

// An authenticator without a key must say so, not fail by chance.
func TestZeroValue(t *testing.T) {
	for name, use := range map[string]func(m *umac.MAC){
		"Write":  func(m *umac.MAC) { m.Write([]byte("forged")) },
		"Sum":    func(m *umac.MAC) { m.Sum(nil, []byte{1}) },
		"Verify": func(m *umac.MAC) { m.Verify([]byte{1}, nil) },
	} {
		func() {
			defer func() {
				if got := recover(); got != "umac: the authenticator has no key" {
					t.Errorf("%s: panic %v", name, got)
				}
			}()
			use(new(umac.MAC))
		}()
	}
}
