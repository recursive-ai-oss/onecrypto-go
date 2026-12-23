// Package umac is the UMAC message authentication code of RFC 4418 with
// AES-128, for the protocols that use it, such as the umac-64@openssh.com and
// umac-128@openssh.com MACs of SSH. Tags have 4, 8, 12 or 16 bytes.
//
//	m, err := umac.New64(key)
//	// for each message:
//	m.Write(data)
//	tag := m.Sum(nil, nonce)
//
// A nonce authenticates ONE message under its key. Two messages tagged with the
// same nonce let an observer of the tags learn about the hash keys and forge.
// Count messages; do not draw short nonces at random. Use one nonce length
// under a key: a shorter nonce is completed with zeros (RFC 4418 3.3), so
// trailing zeros do not make a new nonce, and with 12- and 16-byte tags 01 and
// 01 00 are the same one.
//
// The hash is fixed-width additions, multiplications and shifts, and masks
// where RFC 4418 compares a word with a bound (its section 6.6 asks for that
// care): no branch or index depends on the key or the message. AES is that of
// crypto/aes. [MAC.Verify] compares in constant time. Lengths and nonces are
// public.
package umac

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"math/bits"

	"recursiveai.org/go/onecrypto/internal/errs"
)

const (
	// KeySize is the size of a key in bytes.
	KeySize = 16
	// MaxNonceSize is the longest nonce in bytes; the shortest is 1.
	MaxNonceSize = 16
	// MaxTagSize is the longest tag in bytes.
	MaxTagSize = 16
)

const (
	chunkSize = 1024
	chunkKeys = chunkSize / 4
	maxIters  = MaxTagSize / 4
	// poly64Words is how many 64-bit words of the first layer's output are
	// hashed modulo 2^64-59 before the 128-bit polynomial takes over: 2^17
	// bytes (RFC 4418 5.3.1).
	poly64Words = 1 << 14
)

// iteration is what one of the independent hashes, four bytes of the tag, keeps
// for a key and for the message being read.
type iteration struct {
	// Keys of the second and third layer.
	k64        uint64
	k128       [2]uint64 // high, low
	l3k        [8]uint64 // reduced modulo 2^36-5
	l3pad      uint32
	y          [2]uint64 // second layer accumulator: high, low
	half       uint64    // the first half of a pending 128-bit word
	singleWord uint64    // the first layer's output for a one-chunk message
}

// MAC computes tags under one key, one message after another. It is not safe
// for concurrent use. Make one with [New], [New64] or [New128]: the zero value
// has no key and is not usable, and its Write, Sum and Verify panic.
type MAC struct {
	nhKey [chunkKeys + 4*(maxIters-1)]uint32
	pad   cipher.Block
	iter  [maxIters]iteration
	iters int

	buf    [chunkSize]byte
	n      int
	chunks uint64 // chunks before the buffered one
}

// String does not show the key, so that printing or logging does not leak it.
func (MAC) String() string { return "UMAC" }

// GoString does the same for %#v.
func (m MAC) GoString() string { return m.String() }

// New returns UMAC under a 16-byte key with tags of tagSize bytes: 4, 8, 12 or
// 16 (UMAC-32 to UMAC-128). Other lengths of either give an error matching
// onecrypto.ErrFormat.
//
// A short tag is weak: each attempt forges a 4-byte one with probability about
// 2^-30 (RFC 4418 section 6), and [MAC.Verify] does not limit attempts. A
// protocol should end the session at a wrong tag.
func New(key []byte, tagSize int) (*MAC, error) {
	if len(key) != KeySize {
		return nil, errs.New(errs.ErrFormat, "umac: key must be 16 bytes")
	}
	if tagSize < 4 || tagSize > MaxTagSize || tagSize%4 != 0 {
		return nil, errs.New(errs.ErrFormat, "umac: tags have 4, 8, 12 or 16 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errs.Wrap(errs.ErrUnsupported, "umac: AES", err)
	}
	m := &MAC{iters: tagSize / 4}

	// RFC 4418 5.1.
	l1 := make([]byte, chunkSize+16*(m.iters-1))
	kdf(block, 1, l1)
	for i := range len(l1) / 4 {
		m.nhKey[i] = binary.BigEndian.Uint32(l1[4*i:])
	}
	var l2 [24 * maxIters]byte
	var l3a [64 * maxIters]byte
	var l3b [4 * maxIters]byte
	kdf(block, 2, l2[:24*m.iters])
	kdf(block, 3, l3a[:64*m.iters])
	kdf(block, 4, l3b[:4*m.iters])
	for i := range m.iters {
		it := &m.iter[i]
		const mask = 0x01ffffff01ffffff
		it.k64 = binary.BigEndian.Uint64(l2[24*i:]) & mask
		it.k128[0] = binary.BigEndian.Uint64(l2[24*i+8:]) & mask
		it.k128[1] = binary.BigEndian.Uint64(l2[24*i+16:]) & mask
		for j := range it.l3k {
			it.l3k[j] = mod36(binary.BigEndian.Uint64(l3a[64*i+8*j:]))
		}
		it.l3pad = binary.BigEndian.Uint32(l3b[4*i:])
	}

	var padKey [KeySize]byte
	kdf(block, 0, padKey[:])
	m.pad, err = aes.NewCipher(padKey[:])
	if err != nil {
		return nil, errs.Wrap(errs.ErrUnsupported, "umac: AES", err)
	}
	clear(l1)
	clear(l2[:])
	clear(l3a[:])
	clear(l3b[:])
	clear(padKey[:])
	m.Reset()
	return m, nil
}

// New64 returns UMAC-64: [New] with 8-byte tags.
func New64(key []byte) (*MAC, error) { return New(key, 8) }

// New128 returns UMAC-128: [New] with 16-byte tags.
func New128(key []byte) (*MAC, error) { return New(key, 16) }

// kdf fills out with the key derivation of RFC 4418 3.2.
func kdf(block cipher.Block, index uint64, out []byte) {
	var in, t [16]byte
	binary.BigEndian.PutUint64(in[0:], index)
	for i := uint64(1); len(out) > 0; i++ {
		binary.BigEndian.PutUint64(in[8:], i)
		block.Encrypt(t[:], in[:])
		out = out[copy(out, t[:]):]
	}
	clear(t[:])
}

// TagSize returns the length of the tags.
func (m *MAC) TagSize() int { return 4 * m.iters }

// Reset discards what has been written of the current message.
func (m *MAC) Reset() {
	m.n, m.chunks = 0, 0
	clear(m.buf[:])
	for i := range m.iter {
		it := &m.iter[i]
		it.y, it.half, it.singleWord = [2]uint64{0, 1}, 0, 0
	}
}

// Write takes in the next part of the message. It never returns an error.
func (m *MAC) Write(p []byte) (int, error) {
	m.mustBeKeyed()
	n := len(p)
	for len(p) > 0 {
		// A full chunk is hashed only when more follows: the last chunk of a
		// message is treated differently.
		if m.n == chunkSize {
			m.chunk()
		}
		k := copy(m.buf[m.n:], p)
		m.n += k
		p = p[k:]
	}
	return n, nil
}

// nh is the first layer's hash of RFC 4418 5.2.2 over data, whose length is a
// multiple of 32, with the key words from first on.
func (m *MAC) nh(first int, data []byte) (y uint64) {
	key := m.nhKey[first:]
	for ; len(data) >= 32; data, key = data[32:], key[8:] {
		k := (*[8]uint32)(key)
		d := (*[32]byte)(data)
		le := binary.LittleEndian.Uint32
		y += uint64(le(d[0:])+k[0]) * uint64(le(d[16:])+k[4])
		y += uint64(le(d[4:])+k[1]) * uint64(le(d[20:])+k[5])
		y += uint64(le(d[8:])+k[2]) * uint64(le(d[24:])+k[6])
		y += uint64(le(d[12:])+k[3]) * uint64(le(d[28:])+k[7])
	}
	return y
}

// chunk hashes a full chunk that is not the last one.
func (m *MAC) chunk() {
	for i := range m.iters {
		m.iter[i].feed(m.chunks, m.nh(4*i, m.buf[:])+8*chunkSize)
	}
	m.chunks++
	m.n = 0
}

// feed adds word number index of the first layer's output to the second layer.
func (it *iteration) feed(index, word uint64) {
	switch {
	case index < poly64Words:
		it.y[1] = poly64(it.k64, it.y[1], word)
	case (index-poly64Words)%2 == 0:
		if index == poly64Words {
			// The result so far is the first word of the 128-bit polynomial.
			it.y = poly128(it.k128, [2]uint64{0, 1}, [2]uint64{0, it.y[1]})
		}
		it.half = word
	default:
		it.y = poly128(it.k128, it.y, [2]uint64{it.half, word})
	}
}

const (
	p64Offset = 59 // 2^64 - prime(64)
	p36       = 1<<36 - 5
	p128Off   = 159 // 2^128 - prime(128)
)

// mulAdd64 returns k*y + m modulo 2^64-59, for k below 2^57, y below the prime
// and m below it.
func mulAdd64(k, y, m uint64) uint64 {
	const p = ^uint64(0) - p64Offset + 1
	hi, lo := bits.Mul64(k, y)
	// 2^64 = 59, and hi is below 2^57.
	lo, c := bits.Add64(lo, hi*p64Offset, 0)
	lo, c = bits.Add64(lo, c*p64Offset, 0)
	lo += c * p64Offset
	lo, c = bits.Add64(lo, m, 0)
	lo += c * p64Offset
	// Subtract the prime unless that borrows.
	r, borrow := bits.Sub64(lo, p, 0)
	return r ^ (-borrow & (r ^ lo))
}

// poly64 is one step of POLY(64, 2^64 - 2^32) (RFC 4418 5.3.2). A word at or
// above the bound is hashed as two words; both ways are computed and one is
// selected.
func poly64(k, y, m uint64) uint64 {
	const p = ^uint64(0) - p64Offset + 1
	_, below := bits.Sub64(m, 0xffffffff00000000, 0)
	plain := mulAdd64(k, y, m&-below) // m is below the prime when it is used
	two := mulAdd64(k, mulAdd64(k, y, p-1), m-p64Offset)
	return two ^ (-below & (two ^ plain))
}

// mulAdd128 returns k*y + m modulo 2^128-159, for the words of k below 2^57 and
// y and m below the prime. Numbers are high word, low word.
func mulAdd128(k, y, m [2]uint64) [2]uint64 {
	// The 256-bit product w3..w0.
	h00, w0 := bits.Mul64(k[1], y[1])
	h01, l01 := bits.Mul64(k[1], y[0])
	h10, l10 := bits.Mul64(k[0], y[1])
	h11, l11 := bits.Mul64(k[0], y[0])
	w1, c1 := bits.Add64(h00, l01, 0)
	w1, c2 := bits.Add64(w1, l10, 0)
	w2, c3 := bits.Add64(h01, h10, c1)
	w3 := h11 + c3
	w2, c3 = bits.Add64(w2, l11, c2)
	w3 += c3

	// 2^128 = 159, so fold w3, w2 onto w1, w0.
	a1, a0 := bits.Mul64(w2, p128Off)
	b1, b0 := bits.Mul64(w3, p128Off)
	r0, c := bits.Add64(w0, a0, 0)
	r1, c := bits.Add64(w1, a1, c)
	over := c
	r1, c = bits.Add64(r1, b0, 0)
	over += c + b1
	// The rest above 2^128 is small; fold it once more, then the carry of that.
	r0, c = bits.Add64(r0, over*p128Off, 0)
	r1, c = bits.Add64(r1, 0, c)
	r0, c = bits.Add64(r0, c*p128Off, 0)
	r1 += c

	r0, c = bits.Add64(r0, m[1], 0)
	r1, c = bits.Add64(r1, m[0], c)
	r0, c = bits.Add64(r0, c*p128Off, 0)
	r1 += c

	// Subtract the prime unless that borrows.
	s0, borrow := bits.Sub64(r0, ^uint64(0)-p128Off+1, 0)
	s1, borrow := bits.Sub64(r1, ^uint64(0), borrow)
	keep := -borrow
	return [2]uint64{s1 ^ keep&(s1^r1), s0 ^ keep&(s0^r0)}
}

// poly128 is one step of POLY(128, 2^128 - 2^96).
func poly128(k, y, m [2]uint64) [2]uint64 {
	_, below := bits.Sub64(m[0], 0xffffffff00000000, 0)
	mask := -below
	plain := mulAdd128(k, y, [2]uint64{m[0] & mask, m[1] & mask})
	// marker = p - 1 and m - offset.
	low, borrow := bits.Sub64(m[1], p128Off, 0)
	two := mulAdd128(k, mulAdd128(k, y, [2]uint64{^uint64(0), ^uint64(0) - p128Off}),
		[2]uint64{m[0] - borrow, low})
	return [2]uint64{two[0] ^ mask&(two[0]^plain[0]), two[1] ^ mask&(two[1]^plain[1])}
}

// mod36 returns x modulo 2^36-5.
func mod36(x uint64) uint64 {
	x = x&(1<<36-1) + 5*(x>>36) // below 2^36 + 2^31
	x = x&(1<<36-1) + 5*(x>>36) // below 2^36 + 5
	r, borrow := bits.Sub64(x, p36, 0)
	return r ^ (-borrow & (r ^ x))
}

// l3 is the third layer of RFC 4418 5.4 over the 16 bytes high || low.
func (it *iteration) l3(high, low uint64) uint32 {
	var y uint64
	for i := range 4 {
		y += (high >> (48 - 16*i) & 0xffff) * it.l3k[i]
		y += (low >> (48 - 16*i) & 0xffff) * it.l3k[4+i]
	}
	return uint32(mod36(y)) ^ it.l3pad
}

// hash writes UHASH of the message. It spends the state of the message.
func (m *MAC) hash(out *[MaxTagSize]byte) {
	// The last chunk, padded to a multiple of 32 bytes, at least 32.
	size := max((m.n+31)&^31, 32)
	clear(m.buf[m.n:size])
	for i := range m.iters {
		it := &m.iter[i]
		word := m.nh(4*i, m.buf[:size]) + 8*uint64(m.n)
		var high, low uint64
		switch index := m.chunks; {
		case index == 0:
			// A message of one chunk skips the second layer.
			low = word
		case index < poly64Words:
			it.feed(index, word)
			low = it.y[1]
		default:
			it.feed(index, word)
			// The rest is closed with a one bit and zeros to 16 bytes.
			last := [2]uint64{1 << 63, 0}
			if (index-poly64Words)%2 == 0 {
				last = [2]uint64{it.half, 1 << 63}
			}
			y := poly128(it.k128, it.y, last)
			high, low = y[0], y[1]
		}
		binary.BigEndian.PutUint32(out[4*i:], it.l3(high, low))
	}
}

// Sum appends to dst the tag of the message written so far, under nonce, and
// starts the next message. It panics unless the nonce has 1 to 16 bytes.
func (m *MAC) Sum(dst, nonce []byte) []byte {
	var t [MaxTagSize]byte
	m.finish(&t, nonce)
	return append(dst, t[:m.TagSize()]...)
}

// Verify reports whether tag is the tag of the message written so far under
// nonce, comparing in constant time, and starts the next message. A tag of
// another length than [MAC.TagSize] is never right. It panics unless the nonce
// has 1 to 16 bytes.
func (m *MAC) Verify(nonce, tag []byte) bool {
	var t [MaxTagSize]byte
	m.finish(&t, nonce)
	ok := subtle.ConstantTimeCompare(t[:m.TagSize()], tag) == 1
	clear(t[:])
	return ok
}

// mustBeKeyed stops a zero value, which New has not given any hash.
func (m *MAC) mustBeKeyed() {
	if m.iters == 0 {
		panic("umac: the authenticator has no key")
	}
}

func (m *MAC) finish(t *[MaxTagSize]byte, nonce []byte) {
	m.mustBeKeyed()
	if len(nonce) < 1 || len(nonce) > MaxNonceSize {
		panic("umac: incorrect nonce length")
	}
	// The pad of RFC 4418 3.3: with short tags, neighbouring nonces share one
	// block and the low bits of the nonce choose the part.
	var in, pad [16]byte
	copy(in[:], nonce)
	index := 0
	if size := m.TagSize(); size <= 8 {
		low := byte(16/size - 1)
		index = int(in[len(nonce)-1] & low)
		in[len(nonce)-1] &^= low
	}
	m.pad.Encrypt(pad[:], in[:])
	m.hash(t)
	subtle.XORBytes(t[:], t[:], pad[index*m.TagSize():][:m.TagSize()])
	clear(pad[:])
	m.Reset()
}
