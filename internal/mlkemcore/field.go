package mlkemcore

// Arithmetic in Z_q and in the NTT domain of FIPS 203. Coefficients are secret
// for much of their life, so nothing here branches on, indexes by or divides by
// a value: reductions are a multiplication, a shift and a masked correction.

import (
	"encoding/binary"
	"slices"
)

const (
	n = 256
	q = 3329
)

// poly is a polynomial, or its NTT representation. Coefficients are below q
// except inside ntt and inverseNTT.
type poly [n]uint16

const (
	// barrett is floor(2^24 / q), for compress.
	barrett = 5039
	// wideBarrett is floor(2^32 / q).
	wideBarrett = (1 << 32) / q
	// qNegInv is -q^-1 mod 2^16.
	qNegInv = 3327
	// invScale is 128^-1 * 2^16 mod q.
	invScale = 3303 << 16 % q
)

// reduceOnce maps [0, 2q) to [0, q).
func reduceOnce(x uint32) uint16 {
	x -= q
	x += q & uint32(int32(x)>>31)
	return uint16(x)
}

// reduce maps any x to x mod q: the estimated quotient is at most one short,
// which reduceOnce puts right.
func reduce(x uint32) uint16 {
	t := uint32((uint64(x) * wideBarrett) >> 32)
	return reduceOnce(x - t*q)
}

// montReduce returns a value below 2q equal to x/2^16 mod q, for x below
// q*2^16.
func montReduce(x uint32) uint32 {
	m := (x * qNegInv) & 0xffff
	return (x + m*q) >> 16
}

func add(a, b uint16) uint16 { return reduceOnce(uint32(a) + uint32(b)) }
func sub(a, b uint16) uint16 { return reduceOnce(uint32(a) + q - uint32(b)) }
func mul(a, b uint16) uint16 { return reduce(uint32(a) * uint32(b)) }

func (p *poly) add(a *poly) {
	for i := range p {
		p[i] = add(p[i], a[i])
	}
}

// zetas[i] is 17^BitRev7(i) * 2^16 mod q, in Montgomery form, and gammas[i] is
// 17^(2*BitRev7(i)+1) mod q (FIPS 203 section 4.3).
var zetas, gammas [n / 2]uint16

func init() {
	var pow [256]uint16
	pow[0] = 1
	for i := 1; i < len(pow); i++ {
		pow[i] = mul(pow[i-1], 17)
	}
	for i := range zetas {
		r := 0
		for b := range 7 {
			r |= (i >> b & 1) << (6 - b)
		}
		zetas[i] = reduce(uint32(pow[r]) << 16)
		gammas[i] = pow[2*r+1]
	}
}

// ntt is Algorithm 9, for coefficients below q. No layer reduces its sums: each
// of the seven adds less than 2q to the bound, so all coefficients stay below
// 15q < 2^16 until the reduction at the end.
func (p *poly) ntt() {
	i := 1
	for length := 128; length >= 4; length /= 2 {
		for start := 0; start < n; start += 2 * length {
			z := uint32(zetas[i&(n/2-1)])
			i++
			lo := p[start : start+length]
			hi := p[start+length : start+2*length]
			hi = hi[:len(lo)]
			for j, x := range lo {
				t := uint16(montReduce(z * uint32(hi[j])))
				lo[j] = x + t
				hi[j] = x + 2*q - t
			}
		}
	}
	// The layer of length 2.
	for i := range n / 4 {
		c := (*[4]uint16)(p[4*i:])
		z := uint32(zetas[n/4+i])
		t0, t1 := uint16(montReduce(z*uint32(c[2]))), uint16(montReduce(z*uint32(c[3])))
		x0, x1 := c[0], c[1]
		c[0], c[1] = reduce(uint32(x0+t0)), reduce(uint32(x1+t1))
		c[2], c[3] = reduce(uint32(x0+2*q-t0)), reduce(uint32(x1+2*q-t1))
	}
}

// inverseNTT is Algorithm 10, for coefficients below q. Sums are not reduced,
// so the bound doubles with each layer. Four layers reach 16q; a fifth would
// not fit 16 bits, so everything is reduced below q again before it.
func (p *poly) inverseNTT() {
	i := n/2 - 1
	bound := uint16(q)
	for length := 2; length < n/2; length *= 2 {
		if length == 32 {
			for j := range p {
				p[j] = reduce(uint32(p[j]))
			}
			bound = q
		}
		for start := 0; start < n; start += 2 * length {
			z := uint32(zetas[i&(n/2-1)])
			i--
			lo := p[start : start+length]
			hi := p[start+length : start+2*length]
			hi = hi[:len(lo)]
			for j, x := range lo {
				y := hi[j]
				lo[j] = x + y
				hi[j] = uint16(montReduce(z * uint32(y+bound-x)))
			}
		}
		bound *= 2
	}
	// The last layer, with the division by 128 folded in.
	z := montReduce(uint32(zetas[1]) * invScale)
	lo, hi := (*[n / 2]uint16)(p[:n/2]), (*[n / 2]uint16)(p[n/2:])
	for j := range lo {
		x, y := lo[j], hi[j]
		lo[j] = reduceOnce(montReduce(invScale * uint32(x+y)))
		hi[j] = reduceOnce(montReduce(z * uint32(y+bound-x)))
	}
}

// wide holds a sum of NTT-domain products before its one reduction. A product
// adds less than 2q^2 to a coefficient, so 32 bits hold far more than the four
// of a matrix row.
type wide [n]uint32

// mulAdd adds the NTT-domain product of a and b to s (Algorithms 11 and 12).
func (s *wide) mulAdd(a, b *poly) {
	for i := range n / 2 {
		x, y := (*[2]uint16)(a[2*i:]), (*[2]uint16)(b[2*i:])
		c := (*[2]uint32)(s[2*i:])
		a0, a1 := uint32(x[0]), uint32(x[1])
		b0, b1 := uint32(y[0]), uint32(y[1])
		c[0] += a0*b0 + uint32(reduce(a1*b1))*uint32(gammas[i])
		c[1] += a0*b1 + a1*b0
	}
}

// reduce sets p to the sum.
func (s *wide) reduce(p *poly) {
	for i := range p {
		p[i] = reduce(s[i])
	}
}

// compress is Compress_d of FIPS 203 section 4.2.1, for d below 12:
// round(x * 2^d / q) mod 2^d, without a division.
func compress(x uint16, d uint) uint16 {
	v := uint32(x)<<d + q/2
	t := uint32((uint64(v) * barrett) >> 24)
	r := v - t*q
	t += (q - 1 - r) >> 31 // one more if r >= q
	return uint16(t) & (1<<d - 1)
}

// decompress is Decompress_d: round(y * q / 2^d).
func decompress(y uint16, d uint) uint16 {
	return uint16((uint32(y)*q + 1<<(d-1)) >> d)
}

// pack appends the d-bit encodings of the coefficients of p, ByteEncode_d.
func pack(out []byte, p *poly, d uint) []byte {
	// The widths of a ciphertext of ML-KEM-512 and 768.
	switch d {
	case 4:
		out = slices.Grow(out, n/2)
		b := (*[n / 2]byte)(out[len(out) : len(out)+n/2])
		for i := range b {
			b[i] = byte(p[2*i] | p[2*i+1]<<4)
		}
		return out[:len(out)+n/2]
	case 10:
		out = slices.Grow(out, 5*n/4)
		b := (*[5 * n / 4]byte)(out[len(out) : len(out)+5*n/4])
		for i := range n / 4 {
			c := (*[4]uint16)(p[4*i:])
			v := uint64(c[0]) | uint64(c[1])<<10 | uint64(c[2])<<20 | uint64(c[3])<<30
			d := (*[5]byte)(b[5*i:])
			binary.LittleEndian.PutUint32(d[:4], uint32(v))
			d[4] = byte(v >> 32)
		}
		return out[:len(out)+5*n/4]
	}
	return packBits(out, p, d)
}

// packBits is pack for any width.
func packBits(out []byte, p *poly, d uint) []byte {
	var acc uint32
	var bits uint
	for _, v := range p {
		acc |= uint32(v) << bits
		for bits += d; bits >= 8; bits -= 8 {
			out = append(out, byte(acc))
			acc >>= 8
		}
	}
	return out
}

// unpack reads 256 d-bit values from the 32*d bytes of b into p.
func unpack(p *poly, b []byte, d uint) {
	switch d {
	case 4:
		s := (*[n / 2]byte)(b)
		for i, v := range s {
			p[2*i], p[2*i+1] = uint16(v&15), uint16(v>>4)
		}
		return
	case 10:
		b = b[:5*n/4]
		for i := range n / 4 {
			s := (*[5]byte)(b[5*i:])
			v := uint64(binary.LittleEndian.Uint32(s[:4])) | uint64(s[4])<<32
			c := (*[4]uint16)(p[4*i:])
			c[0], c[1] = uint16(v)&1023, uint16(v>>10)&1023
			c[2], c[3] = uint16(v>>20)&1023, uint16(v>>30)
		}
		return
	}
	unpackBits(p, b, d)
}

// unpackBits is unpack for any width.
func unpackBits(p *poly, b []byte, d uint) {
	var acc uint32
	var bits uint
	for i := range p {
		for bits < d {
			acc |= uint32(b[0]) << bits
			b = b[1:]
			bits += 8
		}
		p[i] = uint16(acc & (1<<d - 1))
		acc >>= d
		bits -= d
	}
}

// decode12 is ByteDecode_12, which reduces each value mod q.
func decode12(p *poly, b []byte) {
	unpack(p, b, 12)
	for i := range p {
		p[i] = reduceOnce(uint32(p[i]))
	}
}
