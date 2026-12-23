package camellia

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"math/bits"

	"recursiveai.org/go/onecrypto/internal/alias"
)

// crypto/cipher asks a Block for its own implementation of a mode through the
// methods NewCTR and NewCBCDecrypter. Those below run eight blocks at a time and
// otherwise behave, panics included, as the generic modes do. Should a Go release
// stop asking, the generic modes run instead, with the same results.

// The panics of the generic modes.
const (
	shortOutput = "crypto/cipher: output smaller than input"
	badOverlap  = "crypto/cipher: invalid buffer overlap"
)

func checkBuffers(dst, src []byte) {
	if len(dst) < len(src) {
		panic(shortOutput)
	}
	if alias.InexactOverlap(dst[:len(src)], src) {
		panic(badOverlap)
	}
}

type ctr struct {
	c      *block
	hi, lo uint64 // the next counter block
	buf    [parallel * BlockSize]byte
	used   int // bytes of buf[:filled] already used
	filled int
}

// String does not show the key stream, so that printing or logging does not
// leak it.
func (*ctr) String() string { return "Camellia CTR" }

// GoString does the same for %#v.
func (x *ctr) GoString() string { return x.String() }

// NewCTR is what [crypto/cipher.NewCTR] calls.
func (c *block) NewCTR(iv []byte) cipher.Stream {
	if len(iv) != BlockSize {
		panic("cipher.NewCTR: IV length must equal block size")
	}
	return &ctr{c: c, hi: binary.BigEndian.Uint64(iv), lo: binary.BigEndian.Uint64(iv[8:])}
}

// next returns the counter block and adds one to it, over all 128 bits.
func (x *ctr) next() (hi, lo uint64) {
	hi, lo = x.hi, x.lo
	var carry uint64
	x.lo, carry = bits.Add64(x.lo, 1, 0)
	x.hi += carry
	return hi, lo
}

// XORKeyStream implements [crypto/cipher.Stream].
func (x *ctr) XORKeyStream(dst, src []byte) {
	checkBuffers(dst, src)
	n := x.drain(dst, src)
	dst, src = dst[n:], src[n:]
	switch {
	case len(src) > BlockSize:
		x.bulk(dst, src)
	case len(src) > 0:
		// One block alone costs less than a batch of eight.
		hi, lo := crypt(x.hi, x.lo, x.c.enc[:x.c.n])
		x.next()
		binary.BigEndian.PutUint64(x.buf[:], hi)
		binary.BigEndian.PutUint64(x.buf[8:], lo)
		x.used, x.filled = 0, BlockSize
		x.drain(dst, src)
	}
}

// drain uses what is left of the buffered key stream.
func (x *ctr) drain(dst, src []byte) int {
	n := subtle.XORBytes(dst, src, x.buf[x.used:x.filled])
	x.used += n
	return n
}

// bulk encrypts src with batches of eight counter blocks, and keeps what is left
// of the last one. It is apart from XORKeyStream so that short calls do not pay
// for clearing the sliced keys.
func (x *ctr) bulk(dst, src []byte) {
	var keys slicedKeys
	keys.set(x.c.enc[:x.c.n])
	for len(src) > 0 {
		var hi, lo planes
		for b := range parallel {
			hi[b], lo[b] = x.next()
		}
		crypt8(&hi, &lo, &keys, x.c.n)
		for b := range parallel {
			binary.BigEndian.PutUint64(x.buf[b*BlockSize:], hi[b])
			binary.BigEndian.PutUint64(x.buf[b*BlockSize+8:], lo[b])
		}
		x.used, x.filled = 0, len(x.buf)
		n := x.drain(dst, src)
		dst, src = dst[n:], src[n:]
	}
}

type cbcDecrypter struct {
	c      *block
	hi, lo uint64 // the ciphertext block before the next one
}

// NewCBCDecrypter is what [crypto/cipher.NewCBCDecrypter] calls, having checked
// the length of iv.
func (c *block) NewCBCDecrypter(iv []byte) cipher.BlockMode {
	x := &cbcDecrypter{c: c}
	x.SetIV(iv)
	return x
}

// BlockSize implements [crypto/cipher.BlockMode].
func (x *cbcDecrypter) BlockSize() int { return BlockSize }

// SetIV replaces the initialization vector, as the generic mode allows.
func (x *cbcDecrypter) SetIV(iv []byte) {
	if len(iv) != BlockSize {
		panic("cipher: incorrect length IV")
	}
	x.hi, x.lo = binary.BigEndian.Uint64(iv), binary.BigEndian.Uint64(iv[8:])
}

// CryptBlocks implements [crypto/cipher.BlockMode].
func (x *cbcDecrypter) CryptBlocks(dst, src []byte) {
	if len(src)%BlockSize != 0 {
		panic("crypto/cipher: input not full blocks")
	}
	checkBuffers(dst, src)
	k := x.c.dec[:x.c.n]
	if len(src) > BlockSize {
		var keys slicedKeys
		keys.set(k)
		for len(src) > BlockSize {
			n := min(len(src)/BlockSize, parallel)
			// The ciphertext is read before dst, which may be src, is written.
			var hi, lo, prevHi, prevLo planes
			for b := range n {
				prevHi[b], prevLo[b] = x.hi, x.lo
				x.hi = binary.BigEndian.Uint64(src[b*BlockSize:])
				x.lo = binary.BigEndian.Uint64(src[b*BlockSize+8:])
				hi[b], lo[b] = x.hi, x.lo
			}
			crypt8(&hi, &lo, &keys, x.c.n)
			for b := range n {
				binary.BigEndian.PutUint64(dst[b*BlockSize:], hi[b]^prevHi[b])
				binary.BigEndian.PutUint64(dst[b*BlockSize+8:], lo[b]^prevLo[b])
			}
			dst, src = dst[n*BlockSize:], src[n*BlockSize:]
		}
	}
	if len(src) > 0 {
		cHi, cLo := binary.BigEndian.Uint64(src), binary.BigEndian.Uint64(src[8:])
		hi, lo := crypt(cHi, cLo, k)
		binary.BigEndian.PutUint64(dst, hi^x.hi)
		binary.BigEndian.PutUint64(dst[8:], lo^x.lo)
		x.hi, x.lo = cHi, cLo
	}
}
