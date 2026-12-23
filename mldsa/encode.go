package mldsa

// The byte encodings of FIPS 204 section 7.1 and 7.2 and the samplers of 7.3.

import (
	"crypto/sha3"
	"encoding/binary"
	"slices"
)

// pack appends the width-bit encodings of the coefficients of p
// (SimpleBitPack).
func pack(out []byte, p *poly, width uint) []byte {
	// The two widths of w1, which every signature attempt and verification
	// packs.
	switch width {
	case 4:
		out = slices.Grow(out, n/2)
		b := (*[n / 2]byte)(out[len(out) : len(out)+n/2])
		for i := range b {
			b[i] = byte(p[2*i] | p[2*i+1]<<4)
		}
		return out[:len(out)+n/2]
	case 6:
		out = slices.Grow(out, 3*n/4)
		b := (*[3 * n / 4]byte)(out[len(out) : len(out)+3*n/4])
		for i := range n / 4 {
			c := (*[4]uint32)(p[4*i:])
			v := c[0] | c[1]<<6 | c[2]<<12 | c[3]<<18
			d := (*[3]byte)(b[3*i:])
			d[0], d[1], d[2] = byte(v), byte(v>>8), byte(v>>16)
		}
		return out[:len(out)+3*n/4]
	}
	return packBits(out, p, width)
}

// packBits is pack for any width.
func packBits(out []byte, p *poly, width uint) []byte {
	var acc uint64
	var have uint
	for _, v := range p {
		acc |= uint64(v) << have
		for have += width; have >= 8; have -= 8 {
			out = append(out, byte(acc))
			acc >>= 8
		}
	}
	return out
}

// unpack reads 256 width-bit values from the 32*width bytes of b into p
// (SimpleBitUnpack).
func unpack(p *poly, b []byte, width uint) {
	// The two widths of z and y.
	switch width {
	case 18: // four values in nine bytes
		b = b[:n/4*9]
		for i := range n / 4 {
			s := (*[9]byte)(b[9*i:])
			v := binary.LittleEndian.Uint64(s[:8])
			c := (*[4]uint32)(p[4*i:])
			c[0] = uint32(v) & (1<<18 - 1)
			c[1] = uint32(v>>18) & (1<<18 - 1)
			c[2] = uint32(v>>36) & (1<<18 - 1)
			c[3] = uint32(v>>54) | uint32(s[8])<<10
		}
		return
	case 20: // two values in five bytes
		b = b[:n/2*5]
		for i := range n / 2 {
			s := (*[5]byte)(b[5*i:])
			v := uint64(binary.LittleEndian.Uint32(s[:4])) | uint64(s[4])<<32
			c := (*[2]uint32)(p[2*i:])
			c[0], c[1] = uint32(v)&(1<<20-1), uint32(v>>20)
		}
		return
	}
	unpackBits(p, b, width)
}

// unpackBits is unpack for any width.
func unpackBits(p *poly, b []byte, width uint) {
	var acc uint64
	var have uint
	for i := range p {
		for have < width {
			acc |= uint64(b[0]) << have
			b = b[1:]
			have += 8
		}
		p[i] = uint32(acc & (1<<width - 1))
		acc >>= width
		have -= width
	}
}

// packSigned appends BitPack(p, a, top): each coefficient c, seen as a signed
// value no greater than top, is written as top - c.
func packSigned(out []byte, p *poly, top uint32, width uint) []byte {
	var t poly
	for i := range p {
		t[i] = sub(top, p[i])
	}
	return pack(out, &t, width)
}

// unpackSigned is BitUnpack, the inverse of packSigned.
func unpackSigned(p *poly, b []byte, top uint32, width uint) {
	unpack(p, b, width)
	for i := range p {
		p[i] = sub(top, p[i])
	}
}

// expandA samples the matrix (Algorithm 32), row by row.
func expandA(rho []byte, k, l int) []poly {
	a := make([]poly, k*l)
	for r := range k {
		for s := range l {
			rejNTTPoly(&a[r*l+s], rho, byte(s), byte(r))
		}
	}
	return a
}

// rejNTTPoly is Algorithm 30. Its input and output are public.
func rejNTTPoly(p *poly, rho []byte, s, r byte) {
	x := sha3.NewSHAKE128()
	x.Write(rho)
	x.Write([]byte{s, r})
	var block [168]byte
	for have := 0; have < n; {
		x.Read(block[:])
		for i := 0; i < len(block) && have < n; i += 3 {
			v := uint32(block[i]) | uint32(block[i+1])<<8 | uint32(block[i+2]&0x7f)<<16
			if v < q {
				p[have] = v
				have++
			}
		}
	}
}

// rejBoundedPoly is Algorithm 31: coefficients in [-eta, eta] from a secret
// seed. Which half bytes are rejected shows in the timing, as FIPS 204 allows:
// they say nothing about the ones kept.
func rejBoundedPoly(p *poly, rho []byte, nonce, eta int) {
	x := sha3.NewSHAKE256()
	x.Write(rho)
	x.Write([]byte{byte(nonce), byte(nonce >> 8)})
	var block [136]byte
	for have := 0; have < n; {
		x.Read(block[:])
		for _, z := range block {
			for _, h := range [2]uint32{uint32(z & 15), uint32(z >> 4)} {
				if have == n {
					return
				}
				if eta == 2 && h < 15 {
					p[have] = sub(2, h-5*((h*205)>>10)) // 2 - (h mod 5)
					have++
				} else if eta == 4 && h < 9 {
					p[have] = sub(4, h)
					have++
				}
			}
		}
	}
}

// expandMask is Algorithm 34.
func expandMask(y []poly, rho []byte, kappa int, gamma1 uint32, width uint) {
	for r := range y {
		x := sha3.NewSHAKE256()
		x.Write(rho)
		x.Write([]byte{byte(kappa + r), byte((kappa + r) >> 8)})
		var buf [32 * 20]byte
		x.Read(buf[:32*width])
		unpackSigned(&y[r], buf[:], gamma1, width)
	}
}

// sampleInBall is Algorithm 29. The challenge and its seed are public: FIPS
// 204 lets the loop over them vary in time.
func sampleInBall(c *poly, seed []byte, tau int) {
	x := sha3.NewSHAKE256()
	x.Write(seed)
	var block [136]byte // one block of the output
	x.Read(block[:])
	signs := binary.LittleEndian.Uint64(block[:8])
	pos := 8
	*c = poly{}
	for i := n - tau; i < n; i++ {
		var j int
		for {
			if pos == len(block) {
				x.Read(block[:])
				pos = 0
			}
			j = int(block[pos])
			pos++
			if j <= i {
				break
			}
		}
		c[i] = c[j]
		c[j] = 1
		if signs>>(i+tau-n)&1 != 0 {
			c[j] = q - 1
		}
	}
}

// packHint is HintBitPack (Algorithm 20). The hint is part of the signature.
func packHint(out []byte, h []poly, omega int) []byte {
	start := len(out)
	out = append(out, make([]byte, omega+len(h))...)
	y := out[start:]
	index := 0
	for i := range h {
		for j, v := range h[i] {
			if v != 0 {
				y[index] = byte(j)
				index++
			}
		}
		y[omega+i] = byte(index)
	}
	return out
}

// unpackHint is HintBitUnpack (Algorithm 21). It accepts only the one encoding
// packHint produces.
func unpackHint(h []poly, y []byte, omega int) bool {
	index := 0
	for i := range h {
		end := int(y[omega+i])
		if end < index || end > omega {
			return false
		}
		for first := index; index < end; index++ {
			if index > first && y[index-1] >= y[index] {
				return false
			}
			h[i][y[index]] = 1
		}
	}
	for ; index < omega; index++ {
		if y[index] != 0 {
			return false
		}
	}
	return true
}
