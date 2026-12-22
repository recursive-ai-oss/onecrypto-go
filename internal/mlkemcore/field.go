package mlkemcore

// Arithmetic in Z_q and in the NTT domain of FIPS 203. Coefficients are secret
// for much of their life, so nothing here branches on, indexes by or divides by
// a value: reductions are a multiplication, a shift and a masked correction.

const (
	n = 256
	q = 3329
)

// poly is a polynomial, or its NTT representation, with coefficients below q.
type poly [n]uint16

// barrett is floor(2^24 / q).
const barrett = 5039

// reduceOnce maps [0, 2q) to [0, q).
func reduceOnce(x uint32) uint16 {
	x -= q
	x += q & uint32(int32(x)>>31)
	return uint16(x)
}

// reduce maps x below 2*q*q to x mod q: the estimated quotient is at most one
// short, which reduceOnce puts right.
func reduce(x uint32) uint16 {
	t := uint32((uint64(x) * barrett) >> 24)
	return reduceOnce(x - t*q)
}

func add(a, b uint16) uint16 { return reduceOnce(uint32(a) + uint32(b)) }
func sub(a, b uint16) uint16 { return reduceOnce(uint32(a) + q - uint32(b)) }
func mul(a, b uint16) uint16 { return reduce(uint32(a) * uint32(b)) }

func (p *poly) add(a *poly) {
	for i := range p {
		p[i] = add(p[i], a[i])
	}
}

// zetas[i] is 17^BitRev7(i) and gammas[i] is 17^(2*BitRev7(i)+1), mod q
// (FIPS 203 section 4.3).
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
		zetas[i] = pow[r]
		gammas[i] = pow[2*r+1]
	}
}

// ntt is Algorithm 9.
func (p *poly) ntt() {
	i := 1
	for length := 128; length >= 2; length /= 2 {
		for start := 0; start < n; start += 2 * length {
			z := zetas[i]
			i++
			for j := start; j < start+length; j++ {
				t := mul(z, p[j+length])
				p[j+length] = sub(p[j], t)
				p[j] = add(p[j], t)
			}
		}
	}
}

// inverseNTT is Algorithm 10; 3303 is 128^-1 mod q.
func (p *poly) inverseNTT() {
	i := 127
	for length := 2; length <= 128; length *= 2 {
		for start := 0; start < n; start += 2 * length {
			z := zetas[i]
			i--
			for j := start; j < start+length; j++ {
				t := p[j]
				p[j] = add(t, p[j+length])
				p[j+length] = mul(z, sub(p[j+length], t))
			}
		}
	}
	for j := range p {
		p[j] = mul(p[j], 3303)
	}
}

// mulAdd adds the NTT-domain product of a and b to p (Algorithms 11 and 12).
func (p *poly) mulAdd(a, b *poly) {
	for i := range n / 2 {
		a0, a1 := uint32(a[2*i]), uint32(a[2*i+1])
		b0, b1 := uint32(b[2*i]), uint32(b[2*i+1])
		c0 := reduce(a0*b0 + uint32(mul(a[2*i+1], b[2*i+1]))*uint32(gammas[i]))
		c1 := reduce(a0*b1 + a1*b0)
		p[2*i] = add(p[2*i], c0)
		p[2*i+1] = add(p[2*i+1], c1)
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
