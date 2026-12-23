package camellia

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
)

type cfbDecrypter struct {
	c    *block
	reg  [BlockSize]byte // the latest ciphertext
	out  [BlockSize]byte // the cipher of the block before it
	used int             // bytes of out already used
}

// String does not show the key stream, so that printing or logging does not
// leak it.
func (*cfbDecrypter) String() string { return "Camellia CFB" }

// GoString does the same for %#v.
func (x *cfbDecrypter) GoString() string { return x.String() }

// NewCFBDecrypter returns the stream of [crypto/cipher.NewCFBDecrypter], which
// deciphers one block at a time and never asks a Block for anything faster.
// Deciphering need not wait for the block before, so this one runs eight blocks
// together. The output is not authenticated.
func (c *block) NewCFBDecrypter(iv []byte) cipher.Stream {
	if len(iv) != BlockSize {
		panic("cipher.newCFB: IV length must equal block size")
	}
	x := &cfbDecrypter{c: c, used: BlockSize}
	copy(x.reg[:], iv)
	return x
}

// XORKeyStream implements [crypto/cipher.Stream].
func (x *cfbDecrypter) XORKeyStream(dst, src []byte) {
	checkBuffers(dst, src)
	for len(src) > 0 {
		if x.used == BlockSize {
			// Two whole blocks or more go in batches.
			if len(src) >= 2*BlockSize {
				n := x.bulk(dst, src)
				dst, src = dst[n:], src[n:]
				continue
			}
			x.c.Encrypt(x.out[:], x.reg[:])
			x.used = 0
		}
		n := min(len(src), BlockSize-x.used)
		copy(x.reg[x.used:], src[:n])
		subtle.XORBytes(dst, src[:n], x.out[x.used:])
		dst, src = dst[n:], src[n:]
		x.used += n
	}
}

// bulk deciphers the whole blocks of src in batches of up to eight, leaving a
// single last one to the caller, and returns the number of bytes done. It is
// called between blocks only.
func (x *cfbDecrypter) bulk(dst, src []byte) (done int) {
	var keys slicedKeys
	keys.set(x.c.enc[:x.c.n])
	for len(src)-done >= 2*BlockSize {
		n := min((len(src)-done)/BlockSize, parallel)
		// The ciphertext is read before dst, which may be src, is written.
		var hi, lo, cHi, cLo planes
		for b := range n {
			cHi[b] = binary.BigEndian.Uint64(src[done+b*BlockSize:])
			cLo[b] = binary.BigEndian.Uint64(src[done+b*BlockSize+8:])
		}
		hi[0] = binary.BigEndian.Uint64(x.reg[:])
		lo[0] = binary.BigEndian.Uint64(x.reg[8:])
		copy(hi[1:n], cHi[:])
		copy(lo[1:n], cLo[:])
		copy(x.reg[:], src[done+(n-1)*BlockSize:])
		crypt8(&hi, &lo, &keys, x.c.n)
		for b := range n {
			binary.BigEndian.PutUint64(dst[done+b*BlockSize:], cHi[b]^hi[b])
			binary.BigEndian.PutUint64(dst[done+b*BlockSize+8:], cLo[b]^lo[b])
		}
		done += n * BlockSize
	}
	return done
}
