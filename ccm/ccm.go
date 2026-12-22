// Package ccm implements the CCM authenticated encryption mode, counter mode
// with CBC-MAC (NIST SP 800-38C and RFC 3610), over a block cipher with 16-byte
// blocks, such as AES or Camellia.
//
//	block, err := aes.NewCipher(key)
//	// ...
//	aead, err := ccm.New(block)
//	// ...
//	sealed := aead.Seal(nil, nonce, plaintext, additionalData)
//
// A nonce must never be used for two messages under one key. Doing so reveals
// the XOR of the plaintexts and allows forgeries.
//
// The nonce length also sets the longest message: with a nonce of n bytes the
// length is written in 15-n bytes, so a 12-byte nonce allows 16 MiB less one
// byte and a 13-byte nonce 64 KiB less one byte. A 7- or 8-byte nonce allows
// any message.
//
// # Side channels
//
// The mode itself has no branch and no table index that depends on the key, the
// plaintext or the tag. The block cipher it is given must offer the same.
package ccm

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"math"
	"strconv"

	"recursiveai.org/go/onecrypto/internal/alias"
	"recursiveai.org/go/onecrypto/internal/errs"
)

const (
	blockSize = 16

	defaultNonceSize = 12
	minNonceSize     = 7
	maxNonceSize     = 13
	minTagSize       = 4
	maxTagSize       = 16
)

// errOpen is returned by Open for a wrong tag, a wrong key and impossible
// lengths alike.
var errOpen = errs.New(errs.ErrTampered, "ccm: message authentication failed")

type block = [blockSize]byte

type ccm struct {
	b                  cipher.Block
	nonceSize, tagSize int
}

// New returns CCM over b with a 12-byte nonce and a 16-byte tag. b must have
// 16-byte blocks and be safe for concurrent use if the result is to be.
//
// Open returns no plaintext unless the tag checks: dst is cleared and the error
// matches onecrypto.ErrTampered. As with the standard library's AEADs, Seal and
// Open panic if the nonce has the wrong length, or if the output overlaps the
// input other than exactly; Seal also panics if the message is too long for the
// nonce length.
func New(b cipher.Block) (cipher.AEAD, error) {
	return NewWithSizes(b, defaultNonceSize, maxTagSize)
}

// NewWithSizes is like [New] for a nonce of 7 to 13 bytes and a tag of 4, 6, 8,
// 10, 12, 14 or 16 bytes. A short tag is easier to forge: use 16 bytes unless a
// format requires otherwise.
func NewWithSizes(b cipher.Block, nonceSize, tagSize int) (cipher.AEAD, error) {
	if n := b.BlockSize(); n != blockSize {
		return nil, errs.New(errs.ErrUnsupported, "ccm: block size "+strconv.Itoa(n)+" is not 16")
	}
	if nonceSize < minNonceSize || nonceSize > maxNonceSize {
		return nil, errs.New(errs.ErrFormat, "ccm: nonce size must be 7 to 13 bytes")
	}
	if tagSize < minTagSize || tagSize > maxTagSize || tagSize%2 != 0 {
		return nil, errs.New(errs.ErrFormat, "ccm: tag size must be an even number from 4 to 16 bytes")
	}
	return &ccm{b, nonceSize, tagSize}, nil
}

func (c *ccm) NonceSize() int { return c.nonceSize }
func (c *ccm) Overhead() int  { return c.tagSize }

// maxLength is the longest message whose length fits in the length field.
func (c *ccm) maxLength() uint64 {
	q := blockSize - 1 - c.nonceSize
	if q >= 8 {
		return math.MaxUint64
	}
	return 1<<(8*q) - 1
}

// mac is a CBC-MAC that takes its input in pieces.
type mac struct {
	b cipher.Block
	x block
	n int // bytes added to the current block
}

func (m *mac) write(p []byte) {
	for len(p) > 0 {
		n := subtle.XORBytes(m.x[m.n:], m.x[m.n:], p)
		m.n += n
		p = p[n:]
		if m.n == blockSize {
			m.b.Encrypt(m.x[:], m.x[:])
			m.n = 0
		}
	}
}

// pad completes the current block with zeros.
func (m *mac) pad() {
	if m.n > 0 {
		m.b.Encrypt(m.x[:], m.x[:])
		m.n = 0
	}
}

// state is the working memory of one Seal or Open, allocated once.
type state struct {
	mac    mac
	a0, s0 block
}

// counter returns the key stream of the message, which starts at counter block
// 1, and leaves in s.s0 the block that masks the tag (SP 800-38C 6.1).
func (c *ccm) counter(s *state, nonce []byte) cipher.Stream {
	s.a0 = block{}
	s.a0[0] = byte(blockSize - 2 - c.nonceSize) // q-1
	copy(s.a0[1:], nonce)
	c.b.Encrypt(s.s0[:], s.a0[:])
	a1 := s.a0
	a1[blockSize-1] = 1
	// The counter never runs out of its q bytes, because the message length
	// fits in as many; so the carry of the standard CTR mode stays inside them.
	return cipher.NewCTR(c.b, a1[:])
}

// tag computes the encrypted CBC-MAC of the message into s.mac.x. counter must
// have been called.
func (c *ccm) tag(s *state, nonce, plaintext, additionalData []byte) {
	q := blockSize - 1 - c.nonceSize
	var b0 block
	b0[0] = byte((c.tagSize-2)/2)<<3 | byte(q-1)
	if len(additionalData) > 0 {
		b0[0] |= 0x40
	}
	copy(b0[1:], nonce)
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(plaintext)))
	copy(b0[blockSize-q:], length[8-q:])
	s.mac = mac{b: c.b}
	s.mac.write(b0[:])

	if a := uint64(len(additionalData)); a > 0 {
		var prefix [10]byte
		n := 2
		switch {
		case a < 0xff00:
			binary.BigEndian.PutUint16(prefix[:], uint16(a))
		case a <= math.MaxUint32:
			prefix[0], prefix[1], n = 0xff, 0xfe, 6
			binary.BigEndian.PutUint32(prefix[2:], uint32(a))
		default:
			prefix[0], prefix[1], n = 0xff, 0xff, 10
			binary.BigEndian.PutUint64(prefix[2:], a)
		}
		s.mac.write(prefix[:n])
		s.mac.write(additionalData)
		s.mac.pad()
	}
	s.mac.write(plaintext)
	s.mac.pad()
	subtle.XORBytes(s.mac.x[:], s.mac.x[:], s.s0[:])
}

func (c *ccm) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != c.nonceSize {
		panic("ccm: incorrect nonce length")
	}
	if uint64(len(plaintext)) > c.maxLength() {
		panic("ccm: message too large for the nonce length")
	}
	ret, out := alias.Grow(dst, len(plaintext)+c.tagSize)
	if alias.InexactOverlap(out, plaintext) || alias.AnyOverlap(out, additionalData) {
		panic("ccm: invalid buffer overlap")
	}
	s := new(state)
	stream := c.counter(s, nonce)
	// The tag covers the plaintext, so it is computed before encrypting, which
	// may happen in place.
	c.tag(s, nonce, plaintext, additionalData)
	stream.XORKeyStream(out[:len(plaintext)], plaintext)
	copy(out[len(plaintext):], s.mac.x[:c.tagSize])
	return ret
}

func (c *ccm) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != c.nonceSize {
		panic("ccm: incorrect nonce length")
	}
	if len(ciphertext) < c.tagSize || uint64(len(ciphertext)-c.tagSize) > c.maxLength() {
		return nil, errOpen
	}
	body := ciphertext[:len(ciphertext)-c.tagSize]
	var tag block
	copy(tag[:], ciphertext[len(body):])
	ret, out := alias.Grow(dst, len(body))
	if alias.InexactOverlap(out, ciphertext) || alias.AnyOverlap(out, additionalData) {
		panic("ccm: invalid buffer overlap")
	}
	s := new(state)
	c.counter(s, nonce).XORKeyStream(out, body)
	c.tag(s, nonce, out, additionalData)
	if subtle.ConstantTimeCompare(s.mac.x[:c.tagSize], tag[:c.tagSize]) != 1 {
		clear(out)
		return nil, errOpen
	}
	return ret, nil
}
