package sntrup761

import (
	"crypto/rand"
	"encoding/binary"
)

// The encodings of section 3 of the specification, and the sampling of small
// and short elements.

const (
	smallBytes   = (p + 3) / 4
	publicBytes  = 1158
	roundedBytes = 1007
)

// encodeSequence is Figure 1: the values r, each below its modulus in m, as
// bytes. The steps depend on the moduli only, which are public.
func encodeSequence(out []byte, r, m []uint32) []byte {
	const limit = 1 << 14
	if len(m) == 1 {
		for v, mod := r[0], m[0]; mod > 1; v, mod = v>>8, (mod+255)>>8 {
			out = append(out, byte(v))
		}
		return out
	}
	n := 0
	for i := 0; i+1 < len(m); i += 2 {
		mod, v := m[i]*m[i+1], r[i]+m[i]*r[i+1]
		for ; mod >= limit; v, mod = v>>8, (mod+255)>>8 {
			out = append(out, byte(v))
		}
		r[n], m[n] = v, mod
		n++
	}
	if len(m)&1 != 0 {
		r[n], m[n] = r[len(m)-1], m[len(m)-1]
		n++
	}
	return encodeSequence(out, r[:n], m[:n])
}

// decodeSequence is Figure 2. It divides by the moduli, so it is for public
// values only: public keys and ciphertexts.
func decodeSequence(out []uint32, s []byte, m []uint32) {
	const limit = 1 << 14
	if len(m) == 1 {
		var v uint32
		for i, b := range s {
			v |= uint32(b) << (8 * i)
		}
		out[0] = v % m[0]
		return
	}
	half := (len(m) + 1) / 2
	low, scale, next := make([]uint32, half), make([]uint32, half), make([]uint32, half)
	for i := 0; i+1 < len(m); i += 2 {
		mod, v, t := m[i]*m[i+1], uint32(0), uint32(1)
		for ; mod >= limit; mod = (mod + 255) >> 8 {
			v, t, s = v+uint32(s[0])*t, t<<8, s[1:]
		}
		low[i/2], scale[i/2], next[i/2] = v, t, mod
	}
	if len(m)&1 != 0 {
		next[half-1] = m[len(m)-1]
	}
	upper := make([]uint32, half)
	decodeSequence(upper, s, next)
	for i := 0; i+1 < len(m); i += 2 {
		v := low[i/2] + scale[i/2]*upper[i/2]
		out[i] = v % m[i]
		out[i+1] = v / m[i] % m[i+1]
	}
	if len(m)&1 != 0 {
		out[len(m)-1] = upper[half-1]
	}
}

func moduli(v uint32) []uint32 {
	m := make([]uint32, p)
	for i := range m {
		m[i] = v
	}
	return m
}

const roundedModulus = (q-1)/3 + 1

// encodePublic appends the encoding of an element of R/q.
func encodePublic(out []byte, h *poly) []byte {
	r := make([]uint32, p)
	for i := range r {
		r[i] = uint32(int32(h[i]) + q12)
	}
	return encodeSequence(out, r, moduli(q))
}

func decodePublic(h *poly, s []byte) {
	r := make([]uint32, p)
	decodeSequence(r, s, moduli(q))
	for i := range h {
		h[i] = int16(int32(r[i]) - q12)
	}
}

// encodeRounded appends the encoding of an element whose coefficients are
// multiples of 3.
func encodeRounded(out []byte, c *poly) []byte {
	r := make([]uint32, p)
	for i := range r {
		// A division by 3 of a multiple of 3, written as a multiplication.
		r[i] = uint32(int32(c[i])+q12) * 10923 >> 15
	}
	return encodeSequence(out, r, moduli(roundedModulus))
}

func decodeRounded(c *poly, s []byte) {
	r := make([]uint32, p)
	decodeSequence(r, s, moduli(roundedModulus))
	for i := range c {
		c[i] = int16(3*int32(r[i]) - q12)
	}
}

// encodeSmall writes four coefficients to a byte, each plus 1 in two bits.
func encodeSmall(out []byte, f *small) {
	clear(out[:smallBytes])
	for i, v := range f {
		out[i/4] |= byte(v+1) << (2 * (i % 4))
	}
}

// decodeSmall returns a non-zero value if s uses the digit 3 or bits past the
// last coefficient, without saying where.
func decodeSmall(f *small, s []byte) (bad byte) {
	for i := range f {
		d := s[i/4] >> (2 * (i % 4)) & 3
		bad |= d & (d >> 1)
		f[i] = int8(d) - 1
	}
	return bad | s[smallBytes-1]>>(2*(p%4))
}

// random32 returns p words from crypto/rand.
func random32() *[p]uint32 {
	var b [4 * p]byte
	rand.Read(b[:])
	var out [p]uint32
	for i := range out {
		out[i] = binary.LittleEndian.Uint32(b[4*i:])
	}
	clear(b[:])
	return &out
}

// randomSmall sets each coefficient to -1, 0 or 1, uniformly to within 2^-30.
func randomSmall(f *small) {
	r := random32()
	for i := range f {
		f[i] = int8(uint64(r[i]&0x3fffffff)*3>>30) - 1
	}
	clear(r[:])
}

// randomShort sets f to a small element with exactly w non-zero coefficients:
// the construction of section 3, which marks w words as odd or even, sorts them
// with a network whose comparisons do not depend on them, and reads two bits.
func randomShort(f *small) {
	r := random32()
	for i := range w {
		r[i] &^= 1
	}
	for i := w; i < p; i++ {
		r[i] = r[i]&^2 | 1
	}
	sortWords(r[:])
	for i := range f {
		f[i] = int8(r[i]&3) - 1
	}
	clear(r[:])
}

// sortWords is Batcher's merge exchange (Knuth, algorithm 5.2.2M).
func sortWords(x []uint32) {
	n := len(x)
	top := 1
	for top < n-top {
		top += top
	}
	for step := top; step > 0; step >>= 1 {
		qq, rr, d := top, 0, step
		for {
			for i := range n - d {
				if i&step == rr {
					minMax(&x[i], &x[i+d])
				}
			}
			if qq == step {
				break
			}
			d, qq, rr = qq-step, qq>>1, step
		}
	}
}

// minMax orders two words without a branch.
func minMax(a, b *uint32) {
	swap := uint32(int64(uint64(*b)-uint64(*a)) >> 63)
	t := swap & (*a ^ *b)
	*a ^= t
	*b ^= t
}
