package camellia

import "math/bits"

// Eight blocks are enciphered together in bitsliced form. Plane i of a half
// block is a 64-bit word that holds bit i of its eight bytes for all eight
// blocks: byte t of the word belongs to byte t of the half block, and bit b of
// that byte to block b. So whatever moves whole bytes of a half block, the
// P-function above all, does the same to each plane, and one pass through the
// S-box circuit serves all 64 bytes.

// parallel is the number of blocks enciphered together.
const parallel = 8

type planes [8]uint64

// slicedKeys holds the subkeys in bitsliced form, the same in all eight blocks.
type slicedKeys [longKeys]planes

func (s *slicedKeys) set(k []uint64) {
	for i, key := range k {
		for b := range 8 {
			s[i][b] = (key >> b & lanes) * 0xff
		}
	}
}

// swap exchanges the bits of a selected by mask<<shift with the bits of b
// selected by mask.
func swap(a, b uint64, shift int, mask uint64) (uint64, uint64) {
	t := (a>>shift ^ b) & mask
	return a ^ t<<shift, b ^ t
}

// transpose exchanges bit i of byte t of word b with bit b of byte t of word i,
// which turns eight half blocks into eight planes and back.
func transpose(w *planes) {
	const m1, m2, m4 = 0x5555555555555555, 0x3333333333333333, 0x0f0f0f0f0f0f0f0f
	w0, w1 := swap(w[0], w[1], 1, m1)
	w2, w3 := swap(w[2], w[3], 1, m1)
	w4, w5 := swap(w[4], w[5], 1, m1)
	w6, w7 := swap(w[6], w[7], 1, m1)
	w0, w2 = swap(w0, w2, 2, m2)
	w1, w3 = swap(w1, w3, 2, m2)
	w4, w6 = swap(w4, w6, 2, m2)
	w5, w7 = swap(w5, w7, 2, m2)
	w[0], w[4] = swap(w0, w4, 4, m4)
	w[1], w[5] = swap(w1, w5, 4, m4)
	w[2], w[6] = swap(w2, w6, 4, m4)
	w[3], w[7] = swap(w3, w7, 4, m4)
}

// round adds F(x, k) to y.
func round(y, x, k *planes) {
	a0, a1, a2, a3 := x[0]^k[0], x[1]^k[1], x[2]^k[2], x[3]^k[3]
	a4, a5, a6, a7 := x[4]^k[4], x[5]^k[5], x[6]^k[6], x[7]^k[7]
	// SBOX4 takes its input byte rotated left by one bit: in those positions
	// each plane is the one below it.
	const s4 = uint64(sbox4Bytes)
	o0, o1, o2, o3, o4, o5, o6, o7 := sboxCircuit(
		a0&^s4|a7&s4, a1&^s4|a0&s4, a2&^s4|a1&s4, a3&^s4|a2&s4,
		a4&^s4|a3&s4, a5&^s4|a4&s4, a6&^s4|a5&s4, a7&^s4|a6&s4)
	// SBOX2 and SBOX3 rotate the output byte left by one and by seven bits.
	const s2, s3 = uint64(sbox2Bytes), uint64(sbox3Bytes)
	const s1 = ^(s2 | s3)
	y[0] ^= p(o0&s1 | o7&s2 | o1&s3)
	y[1] ^= p(o1&s1 | o0&s2 | o2&s3)
	y[2] ^= p(o2&s1 | o1&s2 | o3&s3)
	y[3] ^= p(o3&s1 | o2&s2 | o4&s3)
	y[4] ^= p(o4&s1 | o3&s2 | o5&s3)
	y[5] ^= p(o5&s1 | o4&s2 | o6&s3)
	y[6] ^= p(o6&s1 | o5&s2 | o7&s3)
	y[7] ^= p(o7&s1 | o6&s2 | o0&s3)
}

// flSliced is fl on eight blocks. Rotating a 32-bit word left by one bit moves
// each plane up by one; bit 7 of a byte goes to bit 0 of the byte above, the top
// byte's to the lowest.
func flSliced(x, k *planes) {
	carry := bits.RotateLeft32(uint32((x[7]&k[7])>>32), 8)
	for i := 7; i > 0; i-- {
		x[i] ^= (x[i-1] & k[i-1]) >> 32
	}
	x[0] ^= uint64(carry)
	for i := range x {
		x[i] ^= (x[i] | k[i]) << 32
	}
}

// flInverseSliced is flInverse on eight blocks.
func flInverseSliced(y, k *planes) {
	for i := range y {
		y[i] ^= (y[i] | k[i]) << 32
	}
	carry := bits.RotateLeft32(uint32((y[7]&k[7])>>32), 8)
	for i := 7; i > 0; i-- {
		y[i] ^= (y[i-1] & k[i-1]) >> 32
	}
	y[0] ^= uint64(carry)
}

func xorPlanes(x, k *planes) {
	for i := range x {
		x[i] ^= k[i]
	}
}

// crypt8 is crypt on eight blocks: hi[b] and lo[b] are the halves of block b,
// and are replaced by those of the result. n is the number of subkeys in k.
func crypt8(hi, lo *planes, k *slicedKeys, n int) {
	d1, d2 := *hi, *lo
	transpose(&d1)
	transpose(&d2)
	xorPlanes(&d1, &k[0])
	xorPlanes(&d2, &k[1])
	i := 2
	for {
		for range 3 {
			round(&d2, &d1, &k[i])
			round(&d1, &d2, &k[i+1])
			i += 2
		}
		if i == n-2 {
			break
		}
		flSliced(&d1, &k[i])
		flInverseSliced(&d2, &k[i+1])
		i += 2
	}
	xorPlanes(&d2, &k[n-2])
	xorPlanes(&d1, &k[n-1])
	transpose(&d2)
	transpose(&d1)
	*hi, *lo = d2, d1
}
