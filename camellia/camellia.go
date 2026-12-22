// Package camellia implements the Camellia block cipher of RFC 3713 with 128-,
// 192- and 256-bit keys, as a [crypto/cipher.Block].
//
//	block, err := camellia.NewCipher(key)
//	// ...
//	stream := cipher.NewCTR(block, iv)
//
// A Block enciphers single blocks. Use it through a mode, and prefer an
// authenticated one.
//
// No branch, early exit or memory index depends on the key or the data: the
// S-boxes are computed as logic circuits, not looked up. That makes this
// implementation slower than a table-driven one.
package camellia

import (
	"crypto/cipher"
	"encoding/binary"
	"math/bits"
	"strconv"

	"recursiveai.org/go/onecrypto/internal/errs"
)

// BlockSize is the block size of Camellia in bytes.
const BlockSize = 16

// KeySizeError reports a key that is not 16, 24 or 32 bytes long.
type KeySizeError int

// Error implements the error interface.
func (n KeySizeError) Error() string { return "camellia: invalid key size " + strconv.Itoa(int(n)) }

// Is reports whether target is onecrypto.ErrFormat.
func (n KeySizeError) Is(target error) bool { return target == errs.ErrFormat }

// The subkeys in the order encryption uses them: two for whitening, then groups
// of six for the rounds with two for FL and FLINV between groups, then two for
// whitening again.
const (
	shortKeys = 2 + 18 + 4 + 2
	longKeys  = 2 + 24 + 6 + 2
)

type block struct {
	n        int // subkeys in use
	enc, dec [longKeys]uint64
}

// String does not show the key, so that printing or logging does not leak it.
func (block) String() string { return "Camellia" }

// GoString does the same for %#v.
func (v block) GoString() string { return v.String() }

// NewCipher returns Camellia keyed with 16, 24 or 32 bytes. The result is safe
// for concurrent use. Any other length is a [KeySizeError].
func NewCipher(key []byte) (cipher.Block, error) {
	switch len(key) {
	case 16, 24, 32:
	default:
		return nil, KeySizeError(len(key))
	}
	c := new(block)
	c.expand(key)
	return c, nil
}

type pair struct{ hi, lo uint64 }

// rotate returns the two halves of the 128-bit value rotated left by n.
func (p pair) rotate(n int) pair {
	if n >= 64 {
		p, n = pair{p.lo, p.hi}, n-64
	}
	if n == 0 {
		return p
	}
	return pair{p.hi<<n | p.lo>>(64-n), p.lo<<n | p.hi>>(64-n)}
}

// The constants Sigma1 to Sigma6 of RFC 3713 2.2.
const (
	sigma1 = 0xA09E667F3BCC908B
	sigma2 = 0xB67AE8584CAA73B2
	sigma3 = 0xC6EF372FE94F82BE
	sigma4 = 0x54FF53A5F1D36F1C
	sigma5 = 0x10E527FADE682D1D
	sigma6 = 0xB05688C2B3E6C1FD
)

// The four 128-bit values the subkeys are cut from.
const (
	kl = iota
	kr
	ka
	kb
)

// A subkey is one half, 0 for the left, of a value rotated left.
type subkey struct{ value, rotate, half uint8 }

var shortSchedule = [shortKeys]subkey{
	{kl, 0, 0},   // kw1
	{kl, 0, 1},   // kw2
	{ka, 0, 0},   // k1
	{ka, 0, 1},   // k2
	{kl, 15, 0},  // k3
	{kl, 15, 1},  // k4
	{ka, 15, 0},  // k5
	{ka, 15, 1},  // k6
	{ka, 30, 0},  // ke1
	{ka, 30, 1},  // ke2
	{kl, 45, 0},  // k7
	{kl, 45, 1},  // k8
	{ka, 45, 0},  // k9
	{kl, 60, 1},  // k10
	{ka, 60, 0},  // k11
	{ka, 60, 1},  // k12
	{kl, 77, 0},  // ke3
	{kl, 77, 1},  // ke4
	{kl, 94, 0},  // k13
	{kl, 94, 1},  // k14
	{ka, 94, 0},  // k15
	{ka, 94, 1},  // k16
	{kl, 111, 0}, // k17
	{kl, 111, 1}, // k18
	{ka, 111, 0}, // kw3
	{ka, 111, 1}, // kw4
}

var longSchedule = [longKeys]subkey{
	{kl, 0, 0},   // kw1
	{kl, 0, 1},   // kw2
	{kb, 0, 0},   // k1
	{kb, 0, 1},   // k2
	{kr, 15, 0},  // k3
	{kr, 15, 1},  // k4
	{ka, 15, 0},  // k5
	{ka, 15, 1},  // k6
	{kr, 30, 0},  // ke1
	{kr, 30, 1},  // ke2
	{kb, 30, 0},  // k7
	{kb, 30, 1},  // k8
	{kl, 45, 0},  // k9
	{kl, 45, 1},  // k10
	{ka, 45, 0},  // k11
	{ka, 45, 1},  // k12
	{kl, 60, 0},  // ke3
	{kl, 60, 1},  // ke4
	{kr, 60, 0},  // k13
	{kr, 60, 1},  // k14
	{kb, 60, 0},  // k15
	{kb, 60, 1},  // k16
	{kl, 77, 0},  // k17
	{kl, 77, 1},  // k18
	{ka, 77, 0},  // ke5
	{ka, 77, 1},  // ke6
	{kr, 94, 0},  // k19
	{kr, 94, 1},  // k20
	{ka, 94, 0},  // k21
	{ka, 94, 1},  // k22
	{kl, 111, 0}, // k23
	{kl, 111, 1}, // k24
	{kb, 111, 0}, // kw3
	{kb, 111, 1}, // kw4
}

// expand derives the subkeys (RFC 3713 2.2). The key length is public.
func (c *block) expand(key []byte) {
	var v [4]pair
	v[kl] = pair{binary.BigEndian.Uint64(key), binary.BigEndian.Uint64(key[8:])}
	switch len(key) {
	case 24:
		right := binary.BigEndian.Uint64(key[16:])
		v[kr] = pair{right, ^right}
	case 32:
		v[kr] = pair{binary.BigEndian.Uint64(key[16:]), binary.BigEndian.Uint64(key[24:])}
	}

	d1, d2 := v[kl].hi^v[kr].hi, v[kl].lo^v[kr].lo
	d2 ^= f(d1, sigma1)
	d1 ^= f(d2, sigma2)
	d1 ^= v[kl].hi
	d2 ^= v[kl].lo
	d2 ^= f(d1, sigma3)
	d1 ^= f(d2, sigma4)
	v[ka] = pair{d1, d2}
	d1, d2 = v[ka].hi^v[kr].hi, v[ka].lo^v[kr].lo
	d2 ^= f(d1, sigma5)
	d1 ^= f(d2, sigma6)
	v[kb] = pair{d1, d2}

	schedule := longSchedule[:]
	if len(key) == 16 {
		schedule = shortSchedule[:]
	}
	c.n = len(schedule)
	for i, s := range schedule {
		p := v[s.value].rotate(int(s.rotate))
		c.enc[i] = [2]uint64{p.hi, p.lo}[s.half]
	}
	// Decryption takes the subkeys backwards, the whitening pairs keeping
	// their order (RFC 3713 2.3.3).
	for i := range c.n {
		c.dec[i] = c.enc[c.n-1-i]
	}
	c.dec[0], c.dec[1] = c.dec[1], c.dec[0]
	c.dec[c.n-2], c.dec[c.n-1] = c.dec[c.n-1], c.dec[c.n-2]
}

// f is the F-function of RFC 3713 2.4.1. SBOX2, SBOX3 and SBOX4 are SBOX1 with
// its output or its input rotated, byte by byte.
func f(in, ke uint64) uint64 {
	const (
		sbox2Bytes = 0x00ff0000ff000000 // t2 and t5
		sbox3Bytes = 0x0000ff0000ff0000 // t3 and t6
		sbox4Bytes = 0x000000ff0000ff00 // t4 and t7
	)
	x := in ^ ke
	x = x&^sbox4Bytes | rotateBytes1(x)&sbox4Bytes
	x = sbox1(x)
	x = x&^(sbox2Bytes|sbox3Bytes) | rotateBytes1(x)&sbox2Bytes | rotateBytes7(x)&sbox3Bytes

	t1, t2, t3, t4 := x>>56, x>>48, x>>40, x>>32
	t5, t6, t7, t8 := x>>24, x>>16, x>>8, x
	y1 := t1 ^ t3 ^ t4 ^ t6 ^ t7 ^ t8
	y2 := t1 ^ t2 ^ t4 ^ t5 ^ t7 ^ t8
	y3 := t1 ^ t2 ^ t3 ^ t5 ^ t6 ^ t8
	y4 := t2 ^ t3 ^ t4 ^ t5 ^ t6 ^ t7
	y5 := t1 ^ t2 ^ t6 ^ t7 ^ t8
	y6 := t2 ^ t3 ^ t5 ^ t7 ^ t8
	y7 := t3 ^ t4 ^ t5 ^ t6 ^ t8
	y8 := t1 ^ t4 ^ t5 ^ t6 ^ t7
	return y1<<56 | y2&0xff<<48 | y3&0xff<<40 | y4&0xff<<32 |
		y5&0xff<<24 | y6&0xff<<16 | y7&0xff<<8 | y8&0xff
}

// rotateBytes1 rotates each byte of x left by one bit.
func rotateBytes1(x uint64) uint64 { return x<<1&^lanes | x>>7&lanes }

// rotateBytes7 rotates each byte of x left by seven bits.
func rotateBytes7(x uint64) uint64 { return x>>1&^(lanes<<7) | x<<7&(lanes<<7) }

func fl(x, ke uint64) uint64 {
	x1, x2 := uint32(x>>32), uint32(x)
	k1, k2 := uint32(ke>>32), uint32(ke)
	x2 ^= bits.RotateLeft32(x1&k1, 1)
	x1 ^= x2 | k2
	return uint64(x1)<<32 | uint64(x2)
}

func flInverse(y, ke uint64) uint64 {
	y1, y2 := uint32(y>>32), uint32(y)
	k1, k2 := uint32(ke>>32), uint32(ke)
	y1 ^= y2 | k2
	y2 ^= bits.RotateLeft32(y1&k1, 1)
	return uint64(y1)<<32 | uint64(y2)
}

// crypt runs the Feistel network of RFC 3713 2.3 with the subkeys k.
func crypt(dst, src []byte, k []uint64) {
	_, _ = src[BlockSize-1], dst[BlockSize-1]
	d1 := binary.BigEndian.Uint64(src) ^ k[0]
	d2 := binary.BigEndian.Uint64(src[8:]) ^ k[1]
	for k = k[2:]; ; k = k[8:] {
		for i := 0; i < 6; i += 2 {
			d2 ^= f(d1, k[i])
			d1 ^= f(d2, k[i+1])
		}
		if len(k) == 8 { // six round keys and the final whitening
			break
		}
		d1 = fl(d1, k[6])
		d2 = flInverse(d2, k[7])
	}
	binary.BigEndian.PutUint64(dst, d2^k[6])
	binary.BigEndian.PutUint64(dst[8:], d1^k[7])
}

func (c *block) BlockSize() int { return BlockSize }

func (c *block) Encrypt(dst, src []byte) { crypt(dst, src, c.enc[:c.n]) }

func (c *block) Decrypt(dst, src []byte) { crypt(dst, src, c.dec[:c.n]) }
