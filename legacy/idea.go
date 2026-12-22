package legacy

import "encoding/binary"

// IDEABlockSize is the block size of IDEA in bytes.
const IDEABlockSize = 8

const ideaSubkeys = 52

// IDEA is an IDEA key expanded for decryption (X. Lai and J. Massey, "A
// Proposal for a New Block Encryption Standard", EUROCRYPT 1990, with the
// change of Lai, Massey and Murphy, EUROCRYPT 1991). It is safe for concurrent
// use.
//
// IDEA uses no tables, and no branch or memory index here depends on the key or
// the data. Its 64-bit block limits how much data one key can protect. Use it
// only to read data that already exists.
type IDEA struct {
	enc, dec [ideaSubkeys]uint16
}

// String does not show the key, so that printing or logging does not leak it.
func (IDEA) String() string { return "legacy.IDEA" }

// GoString does the same for %#v.
func (v IDEA) GoString() string { return v.String() }

var _ Cipher = (*IDEA)(nil)

// NewIDEA expands a key of 16 bytes. Any other length is a [KeySizeError].
func NewIDEA(key []byte) (*IDEA, error) {
	if len(key) != 16 {
		return nil, KeySizeError(len(key))
	}
	c := new(IDEA)
	// The subkeys are successive 16-bit words of the key, which is rotated
	// left by 25 bits after every eight.
	hi, lo := binary.BigEndian.Uint64(key), binary.BigEndian.Uint64(key[8:])
	for i := range c.enc {
		if i > 0 && i%8 == 0 {
			hi, lo = hi<<25|lo>>39, lo<<25|hi>>39
		}
		half := hi
		if i%8 >= 4 {
			half = lo
		}
		c.enc[i] = uint16(half >> (48 - 16*(i%4)))
	}
	// Decryption runs the same network with inverted subkeys in reverse
	// order. The two additive ones change places in the inner rounds.
	for r := range 9 {
		d, e := c.dec[6*r:], c.enc[6*(8-r):]
		d[0], d[3] = ideaInverse(e[0]), ideaInverse(e[3])
		if r == 0 || r == 8 {
			d[1], d[2] = -e[1], -e[2]
		} else {
			d[1], d[2] = -e[2], -e[1]
		}
		if r < 8 {
			m := c.enc[6*(7-r):]
			d[4], d[5] = m[4], m[5]
		}
	}
	return c, nil
}

// ideaMul multiplies modulo 2^16+1, where 0 stands for 2^16, without a branch or
// a division.
func ideaMul(a, b uint16) uint16 {
	wide := func(x uint16) uint64 {
		// (x-1)>>16 is all ones only for x = 0.
		return uint64(uint32(x) | (uint32(x)-1)>>16&1<<16)
	}
	p := wide(a) * wide(b) // at most 2^32
	// 2^16 = -1, so the product is its low half minus its high half.
	r := int64(p&0xffff) - int64(p>>16)
	r += r >> 63 & 0x10001
	return uint16(r) // 2^16 becomes 0 again
}

// ideaInverse returns the multiplicative inverse, x^(2^16-1), since the group of
// units has order 2^16.
func ideaInverse(x uint16) uint16 {
	y := x
	for range 15 {
		y = ideaMul(ideaMul(y, y), x)
	}
	return y
}

func ideaCrypt(dst, src []byte, k *[ideaSubkeys]uint16) {
	_, _ = src[7], dst[7]
	x1, x2 := binary.BigEndian.Uint16(src), binary.BigEndian.Uint16(src[2:])
	x3, x4 := binary.BigEndian.Uint16(src[4:]), binary.BigEndian.Uint16(src[6:])
	for i := 0; i < 48; i += 6 {
		a, b := ideaMul(x1, k[i]), x2+k[i+1]
		c, d := x3+k[i+2], ideaMul(x4, k[i+3])
		e := ideaMul(a^c, k[i+4])
		f := ideaMul((b^d)+e, k[i+5])
		e += f
		x1, x2, x3, x4 = a^f, c^f, b^e, d^e
	}
	binary.BigEndian.PutUint16(dst, ideaMul(x1, k[48]))
	binary.BigEndian.PutUint16(dst[2:], x3+k[49])
	binary.BigEndian.PutUint16(dst[4:], x2+k[50])
	binary.BigEndian.PutUint16(dst[6:], ideaMul(x4, k[51]))
}

// BlockSize returns [IDEABlockSize].
func (c *IDEA) BlockSize() int { return IDEABlockSize }

// Decrypt implements [Cipher].
func (c *IDEA) Decrypt(dst, src []byte) { ideaCrypt(dst, src, &c.dec) }

func (c *IDEA) encrypt(dst, src []byte) { ideaCrypt(dst, src, &c.enc) }
