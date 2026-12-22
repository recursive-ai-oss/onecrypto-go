package gcm

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math/rand/v2"
	"os"
	"testing"
)

// seal encrypts in pieces of the given number of bytes.
func seal(t testing.TB, b cipher.Block, nonce, plaintext, additional []byte, piece int) ([]byte, []byte) {
	m, err := New(b, nonce)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, len(plaintext))
	for i := 0; i < len(plaintext); i += piece {
		end := min(i+piece, len(plaintext))
		if err := m.XOR(out[i:end], plaintext[i:end]); err != nil {
			t.Fatal(err)
		}
		if err := m.Absorb(out[i:end]); err != nil {
			t.Fatal(err)
		}
	}
	tag, err := m.Tag(additional)
	if err != nil {
		t.Fatal(err)
	}
	return out, tag[:]
}

func TestAgainstOneShot(t *testing.T) {
	r := rand.NewChaCha8([32]byte{1})
	random := func(n int) []byte {
		b := make([]byte, n)
		r.Read(b)
		return b
	}
	lengths := []int{0, 1, 15, 16, 17, 31, 32, 33, 255, 256, 4095, 4096, 4097, 70000, 1<<20 + 5}
	for _, nonceLen := range []int{1, 8, 12, 13, 16, 64} {
		for _, keyLen := range []int{16, 24, 32} {
			b, err := aes.NewCipher(random(keyLen))
			if err != nil {
				t.Fatal(err)
			}
			a, err := cipher.NewGCMWithNonceSize(b, nonceLen)
			if err != nil {
				t.Fatal(err)
			}
			for i, n := range lengths {
				nonce, plaintext, additional := random(nonceLen), random(n), random(lengths[(i*7)%12])
				want := a.Seal(nil, nonce, plaintext, additional)
				for _, piece := range []int{16, 48, 4096, 64 << 10, 1 << 22} {
					if n > 4097 && piece < 4096 {
						continue
					}
					ct, tag := seal(t, b, nonce, plaintext, additional, piece)
					if !bytes.Equal(append(ct, tag...), want) {
						t.Fatalf("key %d nonce %d length %d piece %d: differs", keyLen, nonceLen, n, piece)
					}
				}
			}
		}
	}
}

// The Wycheproof cases include nonces whose 32-bit counter wraps.
func TestWycheproof(t *testing.T) {
	data, err := os.ReadFile("testdata/aes_gcm_test.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		NumberOfTests int
		TestGroups    []struct {
			Tests []struct {
				TcID                               int
				Key, Iv, Aad, Msg, Ct, Tag, Result string
			}
		}
	}
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	ran := 0
	for _, g := range v.TestGroups {
		for _, c := range g.Tests {
			ran++
			b, err := aes.NewCipher(unhex(c.Key))
			if err != nil {
				t.Fatal(err)
			}
			nonce := unhex(c.Iv)
			if len(nonce) == 0 {
				if _, err := New(b, nonce); err == nil {
					t.Error(c.TcID, "empty nonce accepted")
				}
				continue
			}
			ct, tag := seal(t, b, nonce, unhex(c.Msg), unhex(c.Aad), 32)
			same := bytes.Equal(ct, unhex(c.Ct)) && bytes.Equal(tag, unhex(c.Tag))
			if same != (c.Result != "invalid") {
				t.Error(c.TcID, c.Result, "same:", same)
			}
		}
	}
	if ran != v.NumberOfTests {
		t.Errorf("ran %d of %d", ran, v.NumberOfTests)
	}
}

// The keystream must follow inc32, not a 128-bit counter, where the last 32
// bits of the counter block wrap.
func TestCounterWrap(t *testing.T) {
	b, err := aes.NewCipher(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	m, err := New(b, make([]byte, 12))
	if err != nil {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint32(m.j0[12:], 0xfffffffc)
	got := make([]byte, 16*8+3)
	if err := m.XOR(got[:32], got[:32]); err != nil {
		t.Fatal(err)
	}
	if err := m.XOR(got[32:], got[32:]); err != nil {
		t.Fatal(err)
	}
	var want []byte
	for i := range uint32(9) {
		block := m.j0
		binary.BigEndian.PutUint32(block[12:], 0xfffffffc+1+i)
		b.Encrypt(block[:], block[:])
		want = append(want, block[:]...)
	}
	if !bytes.Equal(got, want[:len(got)]) {
		t.Fatalf("keystream differs:\n%x\n%x", got, want[:len(got)])
	}
}
