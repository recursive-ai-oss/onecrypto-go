// Package gcm computes GCM (NIST SP 800-38D) over a message handed in pieces,
// which the one-shot cipher.AEAD of the standard library cannot do.
//
// AES stays the standard library's: the keystream is its CTR mode, and GHASH is
// its own GCM run over one piece at a time as additional data with no
// plaintext, whose tag is GHASH of that piece under a mask we can compute. The
// pieces are then joined with multiplications in GF(2^128), one per piece,
// done here without tables or branches.
package gcm

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"

	"recursiveai.org/go/onecrypto/internal/errs"
)

// MaxLength is the most plaintext one key and nonce may encrypt (SP 800-38D
// 5.2.1.1): 2^39-256 bits.
const MaxLength = (1<<32 - 2) * 16

// element is a member of GF(2^128) in the bit order of SP 800-38D 6.3: the
// first bit of the block is the most significant bit of hi.
type element struct{ hi, lo uint64 }

var one = element{hi: 1 << 63}

func load(b []byte) element {
	return element{binary.BigEndian.Uint64(b), binary.BigEndian.Uint64(b[8:])}
}

func (x element) add(y element) element { return element{x.hi ^ y.hi, x.lo ^ y.lo} }

// mul is Algorithm 1 of SP 800-38D 6.3, with masks in place of its branches.
func (x element) mul(y element) element {
	var z element
	v := y
	for _, word := range [2]uint64{x.hi, x.lo} {
		for i := 63; i >= 0; i-- {
			m := -(word >> i & 1)
			z.hi ^= v.hi & m
			z.lo ^= v.lo & m
			reduce := -(v.lo & 1)
			v.lo = v.lo>>1 | v.hi<<63
			v.hi = v.hi>>1 ^ 0xe1<<56&reduce
		}
	}
	return z
}

// pow raises x to a public power.
func (x element) pow(n uint64) element {
	r := one
	for ; n > 0; n >>= 1 {
		if n&1 != 0 {
			r = r.mul(x)
		}
		x = x.mul(x)
	}
	return r
}

// hasher computes GHASH times H of a byte string handed in pieces, each but the
// last a whole number of blocks.
type hasher struct {
	z element
	// blocks and length count what has been absorbed.
	blocks, length uint64
}

// Message is one GCM operation. Encrypting is XOR then Absorb of the
// ciphertext; decrypting is Absorb, compare Tag, then XOR. It may not be used
// concurrently.
type Message struct {
	block cipher.Block
	ghash cipher.AEAD
	// mask is what the standard library's GCM adds to GHASH under the nonce
	// used to drive it.
	mask element
	h    element
	// power caches H to the number of blocks of the latest piece.
	power  element
	powerN uint64

	j0       [16]byte
	c        hasher
	streamed uint64
}

var errPiece = errors.New("onecrypto: internal error: GCM piece is not a whole number of blocks")

var zeroNonce [12]byte

// New prepares a message under the block cipher (with 16-byte blocks) and a
// nonce of at least one byte.
func New(block cipher.Block, nonce []byte) (*Message, error) {
	if len(nonce) == 0 {
		return nil, errs.New(errs.ErrFormat, "onecrypto: empty GCM nonce")
	}
	a, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errs.Wrap(errs.ErrUnsupported, "onecrypto: GCM is not available", err)
	}
	m := &Message{block: block, ghash: a}
	var b [16]byte
	block.Encrypt(b[:], b[:])
	m.h = load(b[:])
	b = [16]byte{15: 1}
	block.Encrypt(b[:], b[:])
	m.mask = load(b[:])

	// SP 800-38D 7.1 step 2.
	if len(nonce) == 12 {
		copy(m.j0[:], nonce)
		m.j0[15] = 1
	} else {
		var iv hasher
		if err := m.absorb(&iv, nonce); err != nil {
			return nil, err
		}
		s := iv.z.add(element{lo: uint64(len(nonce)) * 8}.mul(m.h))
		binary.BigEndian.PutUint64(m.j0[:], s.hi)
		binary.BigEndian.PutUint64(m.j0[8:], s.lo)
	}
	return m, nil
}

func (m *Message) hPower(n uint64) element {
	if n != m.powerN || n == 0 {
		m.power, m.powerN = m.h.pow(n), n
	}
	return m.power
}

// absorb adds a piece to h: Z' = Z·H^k + GHASH(piece)·H.
func (m *Message) absorb(h *hasher, piece []byte) error {
	if len(piece) == 0 {
		return nil
	}
	if h.length%16 != 0 {
		return errPiece
	}
	var tag [16]byte
	m.ghash.Seal(tag[:0], zeroNonce[:], nil, piece)
	// The tag is GHASH(piece blocks, length block) plus the mask; removing the
	// length block's term leaves GHASH(piece blocks)·H.
	s := load(tag[:]).add(m.mask).add(element{hi: uint64(len(piece)) * 8}.mul(m.h))
	k := uint64(len(piece)+15) / 16
	if h.blocks > 0 {
		s = s.add(h.z.mul(m.hPower(k)))
	}
	h.z, h.blocks, h.length = s, h.blocks+k, h.length+uint64(len(piece))
	return nil
}

// Absorb adds the next piece of ciphertext to the tag. Every piece but the last
// must be a multiple of 16 bytes long.
func (m *Message) Absorb(ciphertext []byte) error {
	if uint64(len(ciphertext)) > MaxLength-m.c.length {
		return errs.New(errs.ErrLimit, "onecrypto: GCM message too long")
	}
	return m.absorb(&m.c, ciphertext)
}

// XOR applies the keystream to the next piece: it encrypts or decrypts. Every
// piece but the last must be a multiple of 16 bytes long. dst and src must
// overlap entirely or not at all.
func (m *Message) XOR(dst, src []byte) error {
	if m.streamed%16 != 0 && len(src) > 0 {
		return errPiece
	}
	if uint64(len(src)) > MaxLength-m.streamed {
		return errs.New(errs.ErrLimit, "onecrypto: GCM message too long")
	}
	// The counter is the last 32 bits of the block, modulo 2^32 (inc32), where
	// cipher.NewCTR carries into the whole block: split where it wraps.
	counter := binary.BigEndian.Uint32(m.j0[12:]) + 1 + uint32(m.streamed/16)
	m.streamed += uint64(len(src))
	for len(src) > 0 {
		iv := m.j0
		binary.BigEndian.PutUint32(iv[12:], counter)
		n := int(min(uint64(len(src)), (1<<32-uint64(counter))*16))
		cipher.NewCTR(m.block, iv[:]).XORKeyStream(dst[:n], src[:n])
		dst, src = dst[n:], src[n:]
		counter = 0
	}
	return nil
}

// Tag returns the full 16-byte tag over the additional data and the ciphertext
// absorbed. A shorter tag is its prefix.
func (m *Message) Tag(additional []byte) ([16]byte, error) {
	var out [16]byte
	var a hasher
	if err := m.absorb(&a, additional); err != nil {
		return out, err
	}
	s := a.z.mul(m.h.pow(m.c.blocks)).add(m.c.z)
	s = s.add(element{a.length * 8, m.c.length * 8}.mul(m.h))
	m.block.Encrypt(out[:], m.j0[:])
	s = s.add(load(out[:]))
	binary.BigEndian.PutUint64(out[:], s.hi)
	binary.BigEndian.PutUint64(out[8:], s.lo)
	return out, nil
}
