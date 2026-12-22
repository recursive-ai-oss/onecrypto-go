package wycheproof

import (
	"bytes"
	"crypto/cipher"
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto/internal/errs"
)

// CheckAEAD checks what every AEAD of this module promises, for messages around
// the block boundaries: in-place use, a kept prefix, and refusal of any altered
// or truncated input without releasing plaintext.
func CheckAEAD(t *testing.T, a cipher.AEAD) {
	t.Helper()
	nonce := make([]byte, a.NonceSize())
	for i := range nonce {
		nonce[i] = byte(i + 1)
	}
	aad := []byte("additional data, a little longer than one block of any cipher used")
	for _, n := range []int{0, 1, 15, 16, 17, 31, 32, 33, 64, 127, 128, 129, 1000} {
		plain := bytes.Repeat([]byte{0xa5}, n)
		sealed := a.Seal([]byte("prefix"), nonce, plain, aad)
		if string(sealed[:6]) != "prefix" || len(sealed) != 6+n+a.Overhead() {
			t.Fatalf("length %d: bad output shape", n)
		}
		sealed = sealed[6:]

		buf := append(make([]byte, 0, n+a.Overhead()), plain...)
		if got := a.Seal(buf[:0], nonce, buf, aad); !bytes.Equal(got, sealed) {
			t.Fatalf("length %d: in-place Seal differs", n)
		}
		buf = append(buf[:0], sealed...)
		got, err := a.Open(buf[:0], nonce, buf, aad)
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("length %d: in-place Open: %v", n, err)
		}

		refused := func(what string, nonce, sealed, aad []byte) {
			t.Helper()
			dst := bytes.Repeat([]byte{0xee}, n+a.Overhead())
			out, err := a.Open(dst[:0], nonce, sealed, aad)
			if !errors.Is(err, errs.ErrTampered) || out != nil {
				t.Fatalf("length %d: %s: err = %v", n, what, err)
			}
			if n > 0 && bytes.Contains(dst, plain[:min(n, 8)]) && n >= 8 {
				t.Fatalf("length %d: %s: plaintext left in dst", n, what)
			}
		}
		for i := range sealed {
			bad := bytes.Clone(sealed)
			bad[i] ^= 1
			if i < 20 || i >= len(sealed)-20 {
				refused("altered ciphertext", nonce, bad, aad)
			}
		}
		for _, cut := range []int{1, a.Overhead(), len(sealed)} {
			if cut <= len(sealed) {
				refused("truncated", nonce, sealed[:len(sealed)-cut], aad)
			}
		}
		refused("extended", nonce, append(bytes.Clone(sealed), 0), aad)
		refused("altered additional data", nonce, sealed, aad[1:])
		if len(nonce) > 0 {
			other := bytes.Clone(nonce)
			other[len(other)-1] ^= 1
			refused("other nonce", other, sealed, aad)
		}
	}
}
