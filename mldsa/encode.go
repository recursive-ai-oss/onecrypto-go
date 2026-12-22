package mldsa

// The byte encodings of FIPS 204 section 7.1 and 7.2 and the samplers of 7.3.

import "crypto/sha3"

// pack appends the width-bit encodings of the coefficients of p
// (SimpleBitPack).
func pack(out []byte, p *poly, width uint) []byte {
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
	var signs [8]byte
	x.Read(signs[:])
	*c = poly{}
	var j [1]byte
	for i := n - tau; i < n; i++ {
		for {
			x.Read(j[:])
			if int(j[0]) <= i {
				break
			}
		}
		c[i] = c[j[0]]
		bit := i + tau - n
		c[j[0]] = 1
		if signs[bit/8]>>(bit%8)&1 != 0 {
			c[j[0]] = q - 1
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
