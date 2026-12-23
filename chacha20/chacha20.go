// Package chacha20 is the ChaCha20 stream cipher on its own, in the two forms
// protocols use: with a 12-byte nonce and a 32-bit block counter (RFC 8439 2.4),
// and in Bernstein's original form with an 8-byte nonce and a 64-bit block
// counter, as chacha20-poly1305@openssh.com needs.
//
// The cipher authenticates nothing: whoever can change the ciphertext changes
// the plaintext, bit for bit, unnoticed. To protect data use
// recursiveai.org/go/onecrypto/chacha20poly1305. Two messages enciphered with
// the same key and nonce give away the XOR of their plaintexts, so a nonce is
// used once under its key.
//
// The cipher is additions, rotations and XORs at fixed positions: no branch or
// index depends on the key or on the data. Lengths, nonces and counters are
// public.
package chacha20

import (
	"crypto/cipher"
	"math"

	"recursiveai.org/go/onecrypto/internal/alias"
	"recursiveai.org/go/onecrypto/internal/chacha"
	"recursiveai.org/go/onecrypto/internal/errs"
)

const (
	// KeySize is the size of a key in bytes.
	KeySize = 32
	// NonceSize is the size of the nonce of RFC 8439, with which one nonce
	// covers 2^32 blocks, 256 GiB.
	NonceSize = 12
	// NonceSizeOriginal is the size of the nonce of the original cipher, with
	// which the block counter has 64 bits.
	NonceSizeOriginal = 8
	// BlockSize is the length of the keystream block that the counter counts.
	BlockSize = chacha.BlockSize
)

// Cipher is a ChaCha20 keystream and the position in it. It is not safe for
// concurrent use. Make one with [NewCipher]: the zero value has no key and is
// not usable, and its methods panic.
type Cipher struct {
	keyed bool
	state chacha.State
	// buf holds the last block; buf[used:] has not been used yet.
	buf  [BlockSize]byte
	used int
	// next is the number of the block after the last one used, and spent says
	// that the counter has no further block.
	next  uint64
	spent bool
	wide  bool
}

var _ cipher.Stream = (*Cipher)(nil)

// String does not show the key, so that printing or logging does not leak it.
func (Cipher) String() string { return "ChaCha20" }

// GoString does the same for %#v.
func (c Cipher) GoString() string { return c.String() }

// NewCipher returns the keystream of a 32-byte key and a nonce, at block 0. The
// length of the nonce chooses the form: [NonceSize] or [NonceSizeOriginal].
// Other lengths give an error matching onecrypto.ErrFormat.
func NewCipher(key, nonce []byte) (*Cipher, error) {
	if len(key) != KeySize {
		return nil, errs.New(errs.ErrFormat, "chacha20: key must be 32 bytes")
	}
	if len(nonce) != NonceSize && len(nonce) != NonceSizeOriginal {
		return nil, errs.New(errs.ErrFormat, "chacha20: nonce must be 12 or 8 bytes")
	}
	return &Cipher{
		keyed: true,
		state: chacha.New((*[KeySize]byte)(key), nonce),
		used:  BlockSize,
		wide:  len(nonce) == NonceSizeOriginal,
	}, nil
}

// SetNonce starts over at block 0 under another nonce, without allocating. It
// panics if the nonce does not have the length of the one the cipher was made
// with.
func (c *Cipher) SetNonce(nonce []byte) {
	c.mustBeKeyed()
	if want := c.nonceSize(); len(nonce) != want {
		panic("chacha20: incorrect nonce length")
	}
	c.state.SetNonce(nonce)
	c.used, c.next, c.spent = BlockSize, 0, false
}

// mustBeKeyed stops a zero value, whose keystream would leave data as it is.
func (c *Cipher) mustBeKeyed() {
	if !c.keyed {
		panic("chacha20: the cipher has no key")
	}
}

func (c *Cipher) nonceSize() int {
	if c.wide {
		return NonceSizeOriginal
	}
	return NonceSize
}

// SetCounter moves to the start of the block with this number, in either
// direction. Going back over keystream that already enciphered something else
// reuses it, which gives away both plaintexts. It panics if the number does not
// fit the 32-bit counter that goes with a 12-byte nonce.
func (c *Cipher) SetCounter(block uint64) {
	c.mustBeKeyed()
	if !c.wide && block > math.MaxUint32 {
		panic("chacha20: counter out of range")
	}
	c.used, c.next, c.spent = BlockSize, block, false
}

// XORKeyStream XORs src with the next len(src) bytes of the keystream into dst,
// as [cipher.Stream] describes: dst and src overlap entirely or not at all. It
// panics, before writing anything, if dst is shorter than src or if the message
// would run past the last block the counter can number.
func (c *Cipher) XORKeyStream(dst, src []byte) {
	c.mustBeKeyed()
	if len(dst) < len(src) {
		panic("chacha20: output smaller than input")
	}
	dst = dst[:len(src)]
	if alias.InexactOverlap(dst, src) {
		panic("chacha20: invalid buffer overlap")
	}
	if more := len(src) - (BlockSize - c.used); more > 0 {
		// The number of the last block needed, which must exist.
		extra := uint64(more-1) / BlockSize
		last := c.next + extra
		if c.spent || last < c.next || !c.wide && last > math.MaxUint32 {
			panic("chacha20: keystream exhausted")
		}
	}

	n := min(len(src), BlockSize-c.used)
	for i := range n {
		dst[i] = src[i] ^ c.buf[c.used+i]
	}
	c.used += n
	dst, src = dst[n:], src[n:]

	for len(src) >= BlockSize {
		c.seek()
		// A run ends where the low word of the counter wraps.
		blocks := min(uint64(len(src)/BlockSize), 1<<32-uint64(uint32(c.next)))
		size := int(blocks) * BlockSize
		c.state.XORKeyStream(dst[:size], src[:size])
		c.advance(blocks)
		dst, src = dst[size:], src[size:]
	}
	if len(src) > 0 {
		c.seek()
		clear(c.buf[:])
		c.state.XORBlock(&c.buf, &c.buf)
		c.advance(1)
		for i := range src {
			dst[i] = src[i] ^ c.buf[i]
		}
		c.used = len(src)
	}
}

// seek puts the number of the next block into the state.
func (c *Cipher) seek() {
	if c.wide {
		c.state.SetCounter64(c.next)
	} else {
		c.state.In[12] = uint32(c.next)
	}
}

func (c *Cipher) advance(blocks uint64) {
	c.next += blocks
	if c.next == 0 || !c.wide && c.next > math.MaxUint32 {
		c.spent = true
	}
}
