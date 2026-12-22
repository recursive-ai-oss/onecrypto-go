// Package legacy holds algorithms that are needed to read old data and must not
// be used to write new data: the Blowfish, CAST5, IDEA and Twofish block
// ciphers, the RIPEMD-160 hash and DSA signature verification. Nothing in it
// encrypts or signs: a [Cipher] offers only the inverse of its block function,
// and the modes only decrypt. A Cipher is therefore not a
// [crypto/cipher.Block], and cannot be handed to a standard library mode to
// encrypt with.
//
// Decryption here is not authenticated. Changed or truncated ciphertext, and a
// wrong key, produce wrong plaintext without any error. Check an authentication
// tag before decrypting where the format has one; where it has only a checksum
// of the plaintext, treat the output as untrusted until the checksum matches,
// and remember that such a checksum does not prove who wrote the data.
package legacy

import (
	"crypto/cipher"
	"strconv"

	"recursiveai.org/go/onecrypto/internal/errs"
)

// Cipher is a block cipher keyed for decryption: one of the legacy ciphers of
// this package, or any block cipher wrapped by [FromBlock].
type Cipher interface {
	// BlockSize returns the block size in bytes.
	BlockSize() int
	// Decrypt deciphers the first block of src into dst. The two may be the
	// same slice, and must otherwise not overlap. It panics if either is
	// shorter than a block, as a [crypto/cipher.Block] does.
	Decrypt(dst, src []byte)

	// encrypt is the forward block function, which CFB runs to decrypt.
	encrypt(dst, src []byte)
}

// KeySizeError reports a key of a length the cipher does not take.
type KeySizeError int

// Error implements the error interface.
func (n KeySizeError) Error() string {
	return "legacy: invalid key size " + strconv.Itoa(int(n))
}

// Is reports whether target is onecrypto.ErrFormat.
func (n KeySizeError) Is(target error) bool { return target == errs.ErrFormat }

// IVSizeError reports an initialization vector that is not one block long.
type IVSizeError int

// Error implements the error interface.
func (n IVSizeError) Error() string {
	return "legacy: invalid IV size " + strconv.Itoa(int(n))
}

// Is reports whether target is onecrypto.ErrFormat.
func (n IVSizeError) Is(target error) bool { return target == errs.ErrFormat }

// NewCFBDecrypter returns a stream that decrypts CFB with a feedback segment of
// one whole block: the mode [crypto/cipher.NewCFBDecrypter] implements, and
// that other tools call CFB64 for an 8-byte block. It returns an [IVSizeError]
// unless iv is one block long. The iv is copied.
//
// The stream takes ciphertext in pieces of any length. XORKeyStream panics if
// dst is shorter than src; the two must overlap entirely or not at all.
//
// The output is not authenticated; see the package documentation.
//
// OpenDocument packages marked "Blowfish CFB" are described by their
// specification as using [NewCFB8Decrypter], but files written by LibreOffice
// need this function.
func NewCFBDecrypter(c Cipher, iv []byte) (cipher.Stream, error) {
	s, err := newCFB(c, iv)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// NewCFB8Decrypter returns a stream that decrypts CFB with an 8-bit feedback
// segment (NIST SP 800-38A 6.3, s = 8). It returns an [IVSizeError] unless iv
// is one block long. The iv is copied.
//
// The stream takes ciphertext in pieces of any length. XORKeyStream panics if
// dst is shorter than src; the two must overlap entirely or not at all.
//
// The output is not authenticated; see the package documentation.
func NewCFB8Decrypter(c Cipher, iv []byte) (cipher.Stream, error) {
	s, err := newCFB(c, iv)
	if err != nil {
		return nil, err
	}
	return (*cfb8)(s), nil
}

// NewCBCDecrypter returns a CBC decrypter (NIST SP 800-38A 6.2). It returns an
// [IVSizeError] unless iv is one block long. The iv is copied.
//
// CryptBlocks behaves as that of [crypto/cipher.NewCBCDecrypter]: it takes
// whole blocks only and panics otherwise. No padding is removed, and the output
// is not authenticated; see the package documentation. A program that removes
// padding must not let an attacker tell whether it was valid.
func NewCBCDecrypter(c Cipher, iv []byte) (cipher.BlockMode, error) {
	if len(iv) != c.BlockSize() {
		return nil, IVSizeError(len(iv))
	}
	return cipher.NewCBCDecrypter(block{c}, iv), nil
}

// block satisfies cipher.Block for the standard CBC decrypter, which calls only
// Decrypt. It never leaves this package.
type block struct{ Cipher }

func (b block) Encrypt(dst, src []byte) { b.encrypt(dst, src) }

type cfb struct {
	c    Cipher
	reg  []byte // shift register: the latest ciphertext
	out  []byte // forward cipher of the register
	used int    // bytes of out consumed (full-block mode)
}

// String does not show the key, so that printing or logging does not leak it.
func (cfb) String() string { return "legacy CFB stream" }

// GoString does the same for %#v.
func (v cfb) GoString() string { return v.String() }

func newCFB(c Cipher, iv []byte) (*cfb, error) {
	n := c.BlockSize()
	if len(iv) != n {
		return nil, IVSizeError(len(iv))
	}
	buf := make([]byte, 2*n)
	copy(buf, iv)
	return &cfb{c: c, reg: buf[:n], out: buf[n:]}, nil
}

func (s *cfb) XORKeyStream(dst, src []byte) {
	if len(dst) < len(src) {
		panic("legacy: output smaller than input")
	}
	for i, ct := range src {
		if s.used == 0 {
			s.c.encrypt(s.out, s.reg)
		}
		dst[i] = ct ^ s.out[s.used]
		s.reg[s.used] = ct
		s.used = (s.used + 1) % len(s.reg)
	}
}

type cfb8 cfb

func (s *cfb8) XORKeyStream(dst, src []byte) {
	if len(dst) < len(src) {
		panic("legacy: output smaller than input")
	}
	last := len(s.reg) - 1
	for i, ct := range src {
		s.c.encrypt(s.out, s.reg)
		dst[i] = ct ^ s.out[0]
		copy(s.reg, s.reg[1:])
		s.reg[last] = ct
	}
}
