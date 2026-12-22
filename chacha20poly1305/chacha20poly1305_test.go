package chacha20poly1305_test

import (
	"crypto/cipher"
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/chacha20poly1305"
	"recursiveai.org/go/onecrypto/internal/wycheproof"
)

func TestWycheproof(t *testing.T) {
	wycheproof.RunAEAD(t, "testdata/chacha20_poly1305_test.json", func(key []byte, nonceSize, tagSize int) (cipher.AEAD, error) {
		if nonceSize != chacha20poly1305.NonceSize || tagSize != chacha20poly1305.Overhead {
			return nil, errors.New("size not offered")
		}
		return chacha20poly1305.New(key)
	})
}

func TestProperties(t *testing.T) {
	a, err := chacha20poly1305.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	wycheproof.CheckAEAD(t, a)
}

func TestKeySize(t *testing.T) {
	for _, n := range []int{0, 16, 31, 33} {
		if _, err := chacha20poly1305.New(make([]byte, n)); !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("%d bytes: %v", n, err)
		}
	}
}
