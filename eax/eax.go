// Package eax implements the EAX authenticated encryption mode of Bellare,
// Rogaway and Wagner ("The EAX Mode of Operation", FSE 2004) over a block cipher
// with 16-byte blocks, such as AES or Camellia. It uses CMAC (NIST SP 800-38B)
// and CTR mode.
//
//	block, err := aes.NewCipher(key)
//	// ...
//	aead, err := eax.New(block)
//	// ...
//	sealed := aead.Seal(nil, nonce, plaintext, additionalData)
//
// A nonce must never be used for two messages under one key. Doing so reveals
// the XOR of the plaintexts.
//
// # Side channels
//
// The mode itself has no branch and no table index that depends on the key, the
// plaintext or the tag. The block cipher it is given must offer the same.
package eax

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"strconv"

	"recursiveai.org/go/onecrypto/internal/alias"
	"recursiveai.org/go/onecrypto/internal/errs"
)

const (
	blockSize = 16

	defaultNonceSize = 16
	minTagSize       = 8
	maxTagSize       = 16
)

// errOpen is returned by Open for a wrong tag, a wrong key and truncated input
// alike.
var errOpen = errs.New(errs.ErrTampered, "eax: message authentication failed")

type block = [blockSize]byte

type eax struct {
	b                  cipher.Block
	nonceSize, tagSize int
	k1, k2             block // CMAC subkeys
}

// String does not show the key, so that printing or logging does not leak it.
func (eax) String() string { return "EAX" }

// GoString does the same for %#v.
func (v eax) GoString() string { return v.String() }

// New returns EAX over b with a 16-byte nonce, the length OpenPGP uses, and a
// 16-byte tag. b must have 16-byte blocks and be safe for concurrent use if the
// result is to be.
//
// Open computes the tag over the ciphertext before it decrypts anything, so a
// failed message leaves no plaintext; the error matches onecrypto.ErrTampered.
// As with the standard library's AEADs, Seal and Open panic if the nonce has the
// wrong length, or if the output overlaps the input other than exactly.
func New(b cipher.Block) (cipher.AEAD, error) {
	return NewWithSizes(b, defaultNonceSize, maxTagSize)
}

// NewWithSizes is like [New] for a tag of 8 to 16 bytes and a nonce of any
// length. EAX defines the empty nonce, and it is accepted for reading such
// data, but it can be used for only one message per key.
func NewWithSizes(b cipher.Block, nonceSize, tagSize int) (cipher.AEAD, error) {
	if n := b.BlockSize(); n != blockSize {
		return nil, errs.New(errs.ErrUnsupported, "eax: block size "+strconv.Itoa(n)+" is not 16")
	}
	if nonceSize < 0 {
		return nil, errs.New(errs.ErrFormat, "eax: negative nonce size")
	}
	if tagSize < minTagSize || tagSize > maxTagSize {
		return nil, errs.New(errs.ErrFormat, "eax: tag size must be 8 to 16 bytes")
	}
	e := &eax{b: b, nonceSize: nonceSize, tagSize: tagSize}
	var l block
	b.Encrypt(l[:], l[:])
	e.k1 = double(l)
	e.k2 = double(e.k1)
	return e, nil
}

func (e *eax) NonceSize() int { return e.nonceSize }
func (e *eax) Overhead() int  { return e.tagSize }

// double multiplies by x in GF(2^128) without branching on the carry.
func double(in block) (out block) {
	hi, lo := binary.BigEndian.Uint64(in[:8]), binary.BigEndian.Uint64(in[8:])
	carry := hi >> 63
	binary.BigEndian.PutUint64(out[:8], hi<<1|lo>>63)
	binary.BigEndian.PutUint64(out[8:], lo<<1^(0x87&-carry))
	return out
}

// omac sets mac to OMAC^t_K(m), the CMAC of the block [t] followed by m.
func (e *eax) omac(mac *block, t byte, m []byte) {
	*mac = block{}
	mac[blockSize-1] = t
	if len(m) == 0 {
		subtle.XORBytes(mac[:], mac[:], e.k1[:])
		e.b.Encrypt(mac[:], mac[:])
		return
	}
	e.b.Encrypt(mac[:], mac[:])
	for len(m) > blockSize {
		subtle.XORBytes(mac[:], mac[:], m[:blockSize])
		e.b.Encrypt(mac[:], mac[:])
		m = m[blockSize:]
	}
	subkey := &e.k1
	if len(m) < blockSize {
		subkey = &e.k2
		mac[len(m)] ^= 0x80
	}
	subtle.XORBytes(mac[:], mac[:], m)
	subtle.XORBytes(mac[:], mac[:], subkey[:])
	e.b.Encrypt(mac[:], mac[:])
}

// state is the working memory of one Seal or Open, allocated once.
type state struct {
	n, h, c block
}

// tag leaves the full tag of the ciphertext in s.c; s.n must hold OMAC^0 of the
// nonce.
func (e *eax) tag(s *state, ciphertext, additionalData []byte) {
	e.omac(&s.h, 1, additionalData)
	e.omac(&s.c, 2, ciphertext)
	subtle.XORBytes(s.c[:], s.c[:], s.n[:])
	subtle.XORBytes(s.c[:], s.c[:], s.h[:])
}

func (e *eax) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != e.nonceSize {
		panic("eax: incorrect nonce length")
	}
	ret, out := alias.Grow(dst, len(plaintext)+e.tagSize)
	if alias.InexactOverlap(out, plaintext) || alias.AnyOverlap(out, additionalData) {
		panic("eax: invalid buffer overlap")
	}
	s := new(state)
	e.omac(&s.n, 0, nonce)
	body := out[:len(plaintext)]
	cipher.NewCTR(e.b, s.n[:]).XORKeyStream(body, plaintext)
	e.tag(s, body, additionalData)
	copy(out[len(plaintext):], s.c[:e.tagSize])
	return ret
}

func (e *eax) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != e.nonceSize {
		panic("eax: incorrect nonce length")
	}
	if len(ciphertext) < e.tagSize {
		return nil, errOpen
	}
	body := ciphertext[:len(ciphertext)-e.tagSize]
	s := new(state)
	e.omac(&s.n, 0, nonce)
	e.tag(s, body, additionalData)
	ok := subtle.ConstantTimeCompare(s.c[:e.tagSize], ciphertext[len(body):]) == 1
	ret, out := alias.Grow(dst, len(body))
	if alias.InexactOverlap(out, ciphertext) || alias.AnyOverlap(out, additionalData) {
		panic("eax: invalid buffer overlap")
	}
	if !ok {
		clear(out)
		return nil, errOpen
	}
	cipher.NewCTR(e.b, s.n[:]).XORKeyStream(out, body)
	return ret, nil
}
