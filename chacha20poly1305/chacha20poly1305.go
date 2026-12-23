// Package chacha20poly1305 implements the ChaCha20-Poly1305 authenticated
// encryption of RFC 8439.
//
//	aead, err := chacha20poly1305.New(key)
//	// ...
//	sealed := aead.Seal(nil, nonce, plaintext, additionalData)
//
// The nonce has 12 bytes and must never be used for two messages under one key:
// that reveals the XOR of the plaintexts and allows forgeries. With random
// nonces, change the key well before 2^32 messages.
//
// No branch, early exit or memory index depends on the key, the plaintext or the
// tag.
package chacha20poly1305

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"

	"recursiveai.org/go/onecrypto/internal/alias"
	"recursiveai.org/go/onecrypto/internal/chacha"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/poly1305"
)

// The sizes of the construction, in bytes.
const (
	KeySize   = 32
	NonceSize = 12
	Overhead  = 16
)

// maxPlaintext is the most one nonce can protect: the 32-bit block counter
// starts at 1 (RFC 8439 2.8).
const maxPlaintext = (1<<32 - 1) * chacha.BlockSize

// errOpen is returned by Open for a wrong tag, a wrong key and truncated input
// alike.
var errOpen = errs.New(errs.ErrTampered, "chacha20poly1305: message authentication failed")

type aead struct{ key [KeySize]byte }

// String does not show the key, so that printing or logging does not leak it.
func (aead) String() string { return "ChaCha20-Poly1305" }

// GoString does the same for %#v.
func (v aead) GoString() string { return v.String() }

// New returns ChaCha20-Poly1305 with a 32-byte key, which is copied. The result
// is safe for concurrent use.
//
// Open returns no plaintext unless the tag checks, and decrypts nothing before
// it has; the error matches onecrypto.ErrTampered and dst is cleared. As with
// the standard library's AEADs, Seal and Open panic if the nonce has the wrong
// length, if the message is longer than one nonce can protect, or if the output
// overlaps the input other than exactly.
func New(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, errs.New(errs.ErrFormat, "chacha20poly1305: key must be 32 bytes")
	}
	a := new(aead)
	copy(a.key[:], key)
	return a, nil
}

func (a *aead) NonceSize() int { return NonceSize }
func (a *aead) Overhead() int  { return Overhead }

// tag computes the Poly1305 tag under the one-time key taken from block 0, and
// leaves the counter of s at 1.
func tag(s *chacha.State, out *[Overhead]byte, ciphertext, additionalData []byte) {
	var block [chacha.BlockSize]byte
	s.XORBlock(&block, &block) // XOR with zeros: the keystream itself
	s.In[12] = 1
	var p poly1305.State
	p.Init((*[32]byte)(block[:32]))
	p.UpdatePadded(additionalData)
	p.UpdatePadded(ciphertext)
	var lengths [16]byte
	binary.LittleEndian.PutUint64(lengths[0:], uint64(len(additionalData)))
	binary.LittleEndian.PutUint64(lengths[8:], uint64(len(ciphertext)))
	p.Update(lengths[:])
	p.Sum(out)
	p = poly1305.State{}
	clear(block[:])
}

func (a *aead) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != NonceSize {
		panic("chacha20poly1305: incorrect nonce length")
	}
	if uint64(len(plaintext)) > maxPlaintext {
		panic("chacha20poly1305: message too large")
	}
	ret, out := alias.Grow(dst, len(plaintext)+Overhead)
	if alias.InexactOverlap(out, plaintext) || alias.AnyOverlap(out, additionalData) {
		panic("chacha20poly1305: invalid buffer overlap")
	}
	body := out[:len(plaintext)]
	s := chacha.New(&a.key, nonce)
	s.In[12] = 1
	s.XORKeyStream(body, plaintext)
	s.In[12] = 0
	var t [Overhead]byte
	tag(&s, &t, body, additionalData)
	copy(out[len(body):], t[:])
	return ret
}

func (a *aead) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != NonceSize {
		panic("chacha20poly1305: incorrect nonce length")
	}
	if len(ciphertext) < Overhead || uint64(len(ciphertext)) > maxPlaintext+Overhead {
		return nil, errOpen
	}
	body := ciphertext[:len(ciphertext)-Overhead]
	s := chacha.New(&a.key, nonce)
	var t [Overhead]byte
	tag(&s, &t, body, additionalData)
	ok := subtle.ConstantTimeCompare(t[:], ciphertext[len(body):]) == 1
	ret, out := alias.Grow(dst, len(body))
	if alias.InexactOverlap(out, ciphertext) || alias.AnyOverlap(out, additionalData) {
		panic("chacha20poly1305: invalid buffer overlap")
	}
	if !ok {
		clear(out)
		return nil, errOpen
	}
	s.XORKeyStream(out, body)
	return ret, nil
}
