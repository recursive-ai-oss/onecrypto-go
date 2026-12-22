// Package ocb implements the OCB3 authenticated encryption mode of RFC 7253
// over a block cipher with 16-byte blocks, such as AES or Camellia.
//
//	block, err := aes.NewCipher(key)
//	// ...
//	aead, err := ocb.New(block)
//	// ...
//	sealed := aead.Seal(nil, nonce, plaintext, additionalData)
//
// A nonce must never be used for two messages under one key. Doing so reveals
// the relation between the plaintexts and allows forgeries.
//
// # Side channels
//
// The mode itself has no branch and no table index that depends on the key, the
// plaintext or the tag. The block cipher it is given must offer the same.
package ocb

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"math/bits"
	"strconv"

	"recursiveai.org/go/onecrypto/internal/alias"
	"recursiveai.org/go/onecrypto/internal/errs"
)

const (
	blockSize = 16

	defaultNonceSize = 12
	maxNonceSize     = 15
	minTagSize       = 8
	maxTagSize       = 16
)

// errOpen is returned by Open for a wrong tag, a wrong key and truncated input
// alike.
var errOpen = errs.New(errs.ErrTampered, "ocb: message authentication failed")

type block = [blockSize]byte

type ocb struct {
	b                  cipher.Block
	nonceSize, tagSize int
	lStar, lDollar     block
	// l[i] is L_i of RFC 7253 4.1; a block index has at most 63 trailing zeros.
	l [64]block
}

// String does not show the key, so that printing or logging does not leak it.
func (ocb) String() string { return "OCB" }

// GoString does the same for %#v.
func (v ocb) GoString() string { return v.String() }

// New returns OCB over b with a 12-byte nonce, which RFC 7253 recommends, and a
// 16-byte tag. b must have 16-byte blocks and be safe for concurrent use if the
// result is to be.
//
// Open returns no plaintext unless the tag checks: dst is cleared and the error
// matches onecrypto.ErrTampered. As with the standard library's AEADs, Seal and
// Open panic if the nonce has the wrong length, or if the output overlaps the
// input other than exactly.
func New(b cipher.Block) (cipher.AEAD, error) {
	return NewWithSizes(b, defaultNonceSize, maxTagSize)
}

// NewWithSizes is like [New] for a nonce of 1 to 15 bytes and a tag of 8 to 16
// bytes. OpenPGP uses a 15-byte nonce and a 16-byte tag. The tag length takes
// part in the computation, so a message sealed with one length does not open
// with another.
func NewWithSizes(b cipher.Block, nonceSize, tagSize int) (cipher.AEAD, error) {
	if n := b.BlockSize(); n != blockSize {
		return nil, errs.New(errs.ErrUnsupported, "ocb: block size "+strconv.Itoa(n)+" is not 16")
	}
	if nonceSize < 1 || nonceSize > maxNonceSize {
		return nil, errs.New(errs.ErrFormat, "ocb: nonce size must be 1 to 15 bytes")
	}
	if tagSize < minTagSize || tagSize > maxTagSize {
		return nil, errs.New(errs.ErrFormat, "ocb: tag size must be 8 to 16 bytes")
	}
	o := &ocb{b: b, nonceSize: nonceSize, tagSize: tagSize}
	var zero block
	b.Encrypt(o.lStar[:], zero[:])
	o.lDollar = double(o.lStar)
	o.l[0] = double(o.lDollar)
	for i := 1; i < len(o.l); i++ {
		o.l[i] = double(o.l[i-1])
	}
	return o, nil
}

func (o *ocb) NonceSize() int { return o.nonceSize }
func (o *ocb) Overhead() int  { return o.tagSize }

// double multiplies by x in GF(2^128) without branching on the carry.
func double(in block) (out block) {
	hi, lo := binary.BigEndian.Uint64(in[:8]), binary.BigEndian.Uint64(in[8:])
	carry := hi >> 63
	binary.BigEndian.PutUint64(out[:8], hi<<1|lo>>63)
	binary.BigEndian.PutUint64(out[8:], lo<<1^(0x87&-carry))
	return out
}

func xor(dst *block, src []byte) { subtle.XORBytes(dst[:], dst[:], src) }

// state is the working memory of one Seal or Open, allocated once.
type state struct {
	offset, tmp, checksum, sum block
}

// init sets Offset_0 from the nonce (RFC 7253 4.2). The nonce is public, so
// shifting by a number taken from it leaks nothing.
func (o *ocb) init(s *state, nonce []byte) {
	n := &s.tmp
	*n = block{}
	n[0] = byte(o.tagSize*8%128) << 1
	n[blockSize-1-len(nonce)] |= 1
	copy(n[blockSize-len(nonce):], nonce)
	bottom := int(n[15] & 63)
	n[15] &^= 63

	var stretch [24]byte
	o.b.Encrypt(stretch[:16], n[:])
	subtle.XORBytes(stretch[16:], stretch[:8], stretch[1:9])
	shift, skip := bottom%8, bottom/8
	for i := range s.offset {
		s.offset[i] = stretch[skip+i]<<shift | byte(uint16(stretch[skip+i+1])>>(8-shift))
	}
}

// hash leaves HASH(K, A) of RFC 7253 4.1 in s.sum. It uses s.offset.
func (o *ocb) hash(s *state, aad []byte) {
	s.sum, s.offset = block{}, block{}
	for i := uint64(1); len(aad) >= blockSize; i++ {
		xor(&s.offset, o.l[bits.TrailingZeros64(i)][:])
		subtle.XORBytes(s.tmp[:], s.offset[:], aad[:blockSize])
		o.b.Encrypt(s.tmp[:], s.tmp[:])
		xor(&s.sum, s.tmp[:])
		aad = aad[blockSize:]
	}
	if len(aad) > 0 {
		xor(&s.offset, o.lStar[:])
		s.tmp = block{}
		copy(s.tmp[:], aad)
		s.tmp[len(aad)] = 0x80
		xor(&s.tmp, s.offset[:])
		o.b.Encrypt(s.tmp[:], s.tmp[:])
		xor(&s.sum, s.tmp[:])
	}
}

// crypt enciphers or deciphers in into out, which may be in, and leaves the
// full tag in s.tmp.
func (o *ocb) crypt(s *state, out, in, nonce, aad []byte, decrypt bool) {
	o.hash(s, aad)
	o.init(s, nonce)
	s.checksum = block{}
	for i := uint64(1); len(in) >= blockSize; i++ {
		xor(&s.offset, o.l[bits.TrailingZeros64(i)][:])
		if decrypt {
			subtle.XORBytes(s.tmp[:], s.offset[:], in[:blockSize])
			o.b.Decrypt(s.tmp[:], s.tmp[:])
			xor(&s.tmp, s.offset[:])
			xor(&s.checksum, s.tmp[:])
		} else {
			xor(&s.checksum, in[:blockSize])
			subtle.XORBytes(s.tmp[:], s.offset[:], in[:blockSize])
			o.b.Encrypt(s.tmp[:], s.tmp[:])
			xor(&s.tmp, s.offset[:])
		}
		copy(out, s.tmp[:])
		in, out = in[blockSize:], out[blockSize:]
	}
	if n := len(in); n > 0 {
		xor(&s.offset, o.lStar[:])
		o.b.Encrypt(s.tmp[:], s.offset[:]) // Pad
		if !decrypt {
			xor(&s.checksum, in)
		}
		subtle.XORBytes(out, in, s.tmp[:n])
		if decrypt {
			xor(&s.checksum, out[:n])
		}
		s.checksum[n] ^= 0x80
	}
	subtle.XORBytes(s.tmp[:], s.checksum[:], s.offset[:])
	xor(&s.tmp, o.lDollar[:])
	o.b.Encrypt(s.tmp[:], s.tmp[:])
	xor(&s.tmp, s.sum[:])
}

func (o *ocb) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != o.nonceSize {
		panic("ocb: incorrect nonce length")
	}
	ret, out := alias.Grow(dst, len(plaintext)+o.tagSize)
	if alias.InexactOverlap(out, plaintext) || alias.AnyOverlap(out, additionalData) {
		panic("ocb: invalid buffer overlap")
	}
	s := new(state)
	o.crypt(s, out, plaintext, nonce, additionalData, false)
	copy(out[len(plaintext):], s.tmp[:o.tagSize])
	return ret
}

func (o *ocb) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != o.nonceSize {
		panic("ocb: incorrect nonce length")
	}
	if len(ciphertext) < o.tagSize {
		return nil, errOpen
	}
	body := ciphertext[:len(ciphertext)-o.tagSize]
	var tag block
	copy(tag[:], ciphertext[len(body):])
	ret, out := alias.Grow(dst, len(body))
	if alias.InexactOverlap(out, ciphertext) || alias.AnyOverlap(out, additionalData) {
		panic("ocb: invalid buffer overlap")
	}
	s := new(state)
	o.crypt(s, out, body, nonce, additionalData, true)
	if subtle.ConstantTimeCompare(s.tmp[:o.tagSize], tag[:o.tagSize]) != 1 {
		clear(out)
		return nil, errOpen
	}
	return ret, nil
}
