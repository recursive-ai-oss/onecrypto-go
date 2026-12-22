package eax_test

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/eax"
	"recursiveai.org/go/onecrypto/internal/wycheproof"
)

func newAES(key []byte, nonceSize, tagSize int) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return eax.NewWithSizes(b, nonceSize, tagSize)
}

func TestWycheproof(t *testing.T) {
	wycheproof.RunAEAD(t, "testdata/aes_eax_test.json", newAES)
}

func TestProperties(t *testing.T) {
	for _, sizes := range [][2]int{{16, 16}, {0, 8}, {33, 12}} {
		a, err := newAES(make([]byte, 16), sizes[0], sizes[1])
		if err != nil {
			t.Fatal(err)
		}
		wycheproof.CheckAEAD(t, a)
	}
}

func TestSizes(t *testing.T) {
	b, _ := aes.NewCipher(make([]byte, 16))
	for _, sizes := range [][2]int{{-1, 16}, {16, 7}, {16, 17}} {
		if _, err := eax.NewWithSizes(b, sizes[0], sizes[1]); !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("sizes %v: %v", sizes, err)
		}
	}
	small, _ := des.NewTripleDESCipher(make([]byte, 24))
	if _, err := eax.New(small); !errors.Is(err, onecrypto.ErrUnsupported) {
		t.Errorf("8-byte block: %v", err)
	}
}
