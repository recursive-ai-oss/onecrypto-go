// Package keywrap implements AES Key Wrap (RFC 3394, NIST SP 800-38F "KW")
// and AES Key Wrap with Padding (RFC 5649, "KWP").
//
// The key-encryption key is given as a [cipher.Block] with a 16-byte block,
// normally from [crypto/aes.NewCipher], so it can live wherever such a block
// can.
//
// Unwrapping checks the integrity value in constant time. A wrong
// key-encryption key and altered data cannot be told apart, and give one error
// that matches both onecrypto.ErrWrongKey and onecrypto.ErrTampered.
package keywrap

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"

	"recursiveai.org/go/onecrypto/internal/errs"
)

// MaxPlaintext is the longest key data these functions wrap. The standards
// allow more; nothing that is a key needs it.
const MaxPlaintext = 1 << 20

// The initial values: RFC 3394 2.2.3.1 and the constant half of RFC 5649 3.
var defaultIV = [8]byte{0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6}

const paddedIV uint32 = 0xa65959a6

func checkBlock(b cipher.Block) error {
	if b == nil || b.BlockSize() != 16 {
		return errs.New(errs.ErrUnsupported, "keywrap: the cipher must have a 16-byte block")
	}
	return nil
}

func badLength() error { return errs.New(errs.ErrFormat, "keywrap: invalid length") }

// Wrap wraps key data whose length is a multiple of 8 and at least 16 bytes
// (RFC 3394). The result is 8 bytes longer.
func Wrap(block cipher.Block, plaintext []byte) ([]byte, error) {
	if err := checkBlock(block); err != nil {
		return nil, err
	}
	if len(plaintext) < 16 || len(plaintext)%8 != 0 || len(plaintext) > MaxPlaintext {
		return nil, badLength()
	}
	out := make([]byte, 8+len(plaintext))
	copy(out, defaultIV[:])
	copy(out[8:], plaintext)
	wrap(block, out)
	return out, nil
}

// Unwrap reverses [Wrap].
func Unwrap(block cipher.Block, wrapped []byte) ([]byte, error) {
	if err := checkBlock(block); err != nil {
		return nil, err
	}
	if len(wrapped) < 24 || len(wrapped)%8 != 0 || len(wrapped) > MaxPlaintext+8 {
		return nil, badLength()
	}
	buf := append([]byte(nil), wrapped...)
	unwrap(block, buf)
	if subtle.ConstantTimeCompare(buf[:8], defaultIV[:]) != 1 {
		clear(buf)
		return nil, errs.ErrDecryption
	}
	return buf[8:], nil
}

// WrapPadded wraps key data of any length from 1 byte (RFC 5649).
func WrapPadded(block cipher.Block, plaintext []byte) ([]byte, error) {
	if err := checkBlock(block); err != nil {
		return nil, err
	}
	if len(plaintext) == 0 || len(plaintext) > MaxPlaintext {
		return nil, badLength()
	}
	out := make([]byte, 8+(len(plaintext)+7)/8*8)
	binary.BigEndian.PutUint32(out, paddedIV)
	binary.BigEndian.PutUint32(out[4:], uint32(len(plaintext)))
	copy(out[8:], plaintext)
	// RFC 5649 4.1: a single semiblock is one block encryption.
	if len(out) == 16 {
		block.Encrypt(out, out)
	} else {
		wrap(block, out)
	}
	return out, nil
}

// UnwrapPadded reverses [WrapPadded].
func UnwrapPadded(block cipher.Block, wrapped []byte) ([]byte, error) {
	if err := checkBlock(block); err != nil {
		return nil, err
	}
	if len(wrapped) < 16 || len(wrapped)%8 != 0 || len(wrapped) > MaxPlaintext+8 {
		return nil, badLength()
	}
	buf := append([]byte(nil), wrapped...)
	if len(buf) == 16 {
		block.Decrypt(buf, buf)
	} else {
		unwrap(block, buf)
	}
	// RFC 5649 3: the constant, 8(n-1) < MLI <= 8n, and zero padding. All three
	// are evaluated without branching on the decrypted bytes.
	data := buf[8:]
	n := uint64(len(data))
	mli := uint64(binary.BigEndian.Uint32(buf[4:8]))
	ok := subtle.ConstantTimeEq(int32(binary.BigEndian.Uint32(buf)), int32(-0x59a6a65a))
	// pad = n - mli is in 0..7 exactly when no bit above the third is set; an
	// mli above n wraps around to a huge value.
	pad := n - mli
	ok &= int(((pad>>3 | -(pad >> 3)) >> 63) ^ 1)
	var nonzero byte
	for i := 0; i < 8; i++ {
		// Byte n-8+i is padding when i >= 8-pad.
		isPad := byte(int64(7-uint64(i)-(pad&7)) >> 63)
		nonzero |= data[len(data)-8+i] & isPad
	}
	ok &= subtle.ConstantTimeByteEq(nonzero, 0)
	if ok != 1 {
		clear(buf)
		return nil, errs.ErrDecryption
	}
	// The length is part of a value that passed the integrity check.
	return data[:mli:mli], nil
}

// wrap runs RFC 3394 2.2.1 in place: buf holds A followed by the semiblocks.
func wrap(block cipher.Block, buf []byte) {
	n := len(buf)/8 - 1
	var b [16]byte
	copy(b[:8], buf)
	for j := 0; j < 6; j++ {
		for i := 1; i <= n; i++ {
			copy(b[8:], buf[8*i:])
			block.Encrypt(b[:], b[:])
			t := binary.BigEndian.Uint64(b[:8]) ^ uint64(n*j+i)
			binary.BigEndian.PutUint64(b[:8], t)
			copy(buf[8*i:8*i+8], b[8:])
		}
	}
	copy(buf[:8], b[:8])
	clear(b[:])
}

// unwrap runs RFC 3394 2.2.2 in place.
func unwrap(block cipher.Block, buf []byte) {
	n := len(buf)/8 - 1
	var b [16]byte
	copy(b[:8], buf)
	for j := 5; j >= 0; j-- {
		for i := n; i >= 1; i-- {
			t := binary.BigEndian.Uint64(b[:8]) ^ uint64(n*j+i)
			binary.BigEndian.PutUint64(b[:8], t)
			copy(b[8:], buf[8*i:])
			block.Decrypt(b[:], b[:])
			copy(buf[8*i:8*i+8], b[8:])
		}
	}
	copy(buf[:8], b[:8])
	clear(b[:])
}
