package ccm_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/camellia"
	"recursiveai.org/go/onecrypto/ccm"
	"recursiveai.org/go/onecrypto/internal/wycheproof"
)

func over(newBlock func([]byte) (cipher.Block, error)) func([]byte, int, int) (cipher.AEAD, error) {
	return func(key []byte, nonceSize, tagSize int) (cipher.AEAD, error) {
		b, err := newBlock(key)
		if err != nil {
			return nil, err
		}
		return ccm.NewWithSizes(b, nonceSize, tagSize)
	}
}

func TestWycheproofAES(t *testing.T) {
	wycheproof.RunAEAD(t, "testdata/aes_ccm_test.json", over(aes.NewCipher))
}

func TestWycheproofCamellia(t *testing.T) {
	wycheproof.RunAEAD(t, "testdata/camellia_ccm_test.json", over(camellia.NewCipher))
}

func TestProperties(t *testing.T) {
	for _, sizes := range [][2]int{{12, 16}, {7, 4}, {13, 8}} {
		a, err := over(aes.NewCipher)(make([]byte, 16), sizes[0], sizes[1])
		if err != nil {
			t.Fatal(err)
		}
		wycheproof.CheckAEAD(t, a)
	}
}

// Additional data of 0xff00 bytes and more has a longer length prefix.
func TestLongAdditionalData(t *testing.T) {
	a, err := over(aes.NewCipher)(make([]byte, 16), 12, 16)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 12)
	for _, n := range []int{0xfeff, 0xff00, 0x10001} {
		aad := bytes.Repeat([]byte{7}, n)
		sealed := a.Seal(nil, nonce, []byte("x"), aad)
		if _, err := a.Open(nil, nonce, sealed, aad); err != nil {
			t.Errorf("%d bytes: %v", n, err)
		}
		if _, err := a.Open(nil, nonce, sealed, aad[1:]); !errors.Is(err, onecrypto.ErrTampered) {
			t.Errorf("%d bytes, one missing: %v", n, err)
		}
	}
}

func TestLimits(t *testing.T) {
	b, _ := aes.NewCipher(make([]byte, 16))
	for _, sizes := range [][2]int{{6, 16}, {14, 16}, {12, 2}, {12, 5}, {12, 18}} {
		if _, err := ccm.NewWithSizes(b, sizes[0], sizes[1]); !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("sizes %v: %v", sizes, err)
		}
	}
	small, _ := des.NewTripleDESCipher(make([]byte, 24))
	if _, err := ccm.New(small); !errors.Is(err, onecrypto.ErrUnsupported) {
		t.Errorf("8-byte block: %v", err)
	}

	a, err := ccm.NewWithSizes(b, 13, 16)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 13)
	if _, err := a.Open(nil, nonce, make([]byte, 1<<16+16), nil); !errors.Is(err, onecrypto.ErrTampered) {
		t.Errorf("Open of an impossible length: %v", err)
	}
	a.Seal(nil, nonce, make([]byte, 1<<16-1), nil)
	defer func() {
		if recover() == nil {
			t.Error("Seal of an over-long message did not panic")
		}
	}()
	a.Seal(nil, nonce, make([]byte, 1<<16), nil)
}
