package cms

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/sha1"
	"crypto/subtle"
	"io"
	"slices"

	"recursiveai.org/go/onecrypto/keywrap"
)

// wrapAES wraps a content key under an AES key-encryption key.
func wrapAES(kek, cek []byte, padded bool) ([]byte, error) {
	b, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	if padded {
		return keywrap.WrapPadded(b, cek)
	}
	return keywrap.Wrap(b, cek)
}

// unwrapKey unwraps a content key that must come out keyLen bytes long, or
// any MAC key length. It reports failure as one bit, whatever went wrong.
func (d *decryption) unwrapKey(w keyWrap, kek, wrapped []byte, keyLen int) ([]byte, bool) {
	if len(kek) != w.keyLen {
		return nil, false
	}
	if w.triple {
		return unwrap3DES(kek, wrapped, keyLen)
	}
	b, err := aes.NewCipher(kek)
	if err != nil {
		return nil, false
	}
	unwrap := keywrap.Unwrap
	if w.padded {
		unwrap = keywrap.UnwrapPadded
	}
	cek, err := unwrap(b, wrapped)
	if err != nil || !d.fits(len(cek), keyLen) {
		return nil, false
	}
	return cek, true
}

// The fixed IV of the second pass of RFC 3217 3.
var tripleDESWrapIV = []byte{0x4a, 0xdd, 0xa2, 0x2c, 0x79, 0xe8, 0x21, 0x05}

// unwrap3DES reads a Triple DES key wrapped under Triple DES (RFC 3217 3.2).
// It is only read.
func unwrap3DES(kek, wrapped []byte, keyLen int) ([]byte, bool) {
	// An 8-byte IV, the 24-byte key and an 8-byte checksum.
	if len(wrapped) != 40 || keyLen != 24 {
		return nil, false
	}
	b, err := des.NewTripleDESCipher(kek)
	if err != nil {
		return nil, false
	}
	buf := make([]byte, 40)
	cipher.NewCBCDecrypter(b, tripleDESWrapIV).CryptBlocks(buf, wrapped)
	slices.Reverse(buf)
	cipher.NewCBCDecrypter(b, buf[:8]).CryptBlocks(buf[8:], buf[8:])
	sum := sha1.Sum(buf[8:32])
	if subtle.ConstantTimeCompare(sum[:8], buf[32:]) != 1 {
		return nil, false
	}
	return buf[8:32], true
}

// wrapPassword wraps a content key as RFC 3211 2.3.1: a length, a check value
// and the key, encrypted twice in CBC.
func wrapPassword(random io.Reader, b cipher.Block, iv, cek []byte) ([]byte, error) {
	bs := b.BlockSize()
	n := max((4+len(cek)+bs-1)/bs, 2) * bs
	buf := make([]byte, n)
	buf[0] = byte(len(cek))
	for i := range 3 {
		buf[1+i] = ^cek[i]
	}
	copy(buf[4:], cek)
	if _, err := io.ReadFull(random, buf[4+len(cek):]); err != nil {
		return nil, err
	}
	enc := cipher.NewCBCEncrypter(b, iv)
	enc.CryptBlocks(buf, buf)
	// The second pass goes on from the last block of the first.
	enc.CryptBlocks(buf, buf)
	return buf, nil
}

// The longest password-wrapped key read: enough for any content key with the
// padding some writers add.
const maxPasswordWrapped = 512

// unwrapPassword reverses wrapPassword (RFC 3211 2.3.2). The content key must
// be keyLen bytes long; the check value and the length are compared in
// constant time. A MAC key states its own length, which is then used once the
// check has passed.
func (d *decryption) unwrapPassword(b cipher.Block, iv, wrapped []byte, keyLen int) ([]byte, bool) {
	bs := b.BlockSize()
	n := len(wrapped)
	if n < 2*bs || n%bs != 0 || n > maxPasswordWrapped || keyLen < 3 || !d.anyLength && keyLen+4 > n {
		return nil, false
	}
	buf := make([]byte, n)
	defer clear(buf)
	// Undo the second pass: its last block first, whose plaintext is the IV the
	// pass started from.
	cipher.NewCBCDecrypter(b, wrapped[n-2*bs:n-bs]).CryptBlocks(buf[n-bs:], wrapped[n-bs:])
	cipher.NewCBCDecrypter(b, buf[n-bs:]).CryptBlocks(buf[:n-bs], wrapped[:n-bs])
	cipher.NewCBCDecrypter(b, iv).CryptBlocks(buf, buf)
	check := [3]byte{^buf[4], ^buf[5], ^buf[6]}
	ok := subtle.ConstantTimeCompare(check[:], buf[1:4])
	if d.anyLength {
		if stated := int(buf[0]); ok == 1 && d.fits(stated, keyLen) && stated+4 <= n {
			return slices.Clone(buf[4 : 4+stated]), true
		}
		return nil, false
	}
	ok &= subtle.ConstantTimeByteEq(buf[0], byte(keyLen))
	return slices.Clone(buf[4 : 4+keyLen]), ok == 1
}
