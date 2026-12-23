package argon2

import (
	"encoding/binary"
	"math/bits"
	"runtime"
	"sync"

	"recursiveai.org/go/onecrypto/internal/blake2b"
)

const (
	blockBytes = 1024
	blockWords = blockBytes / 8
	slices     = 4 // SL of RFC 9106 3.4

	// Segments shorter than this are not worth a goroutine.
	minParallelSegment = 32
)

type block [blockWords]uint64

// filler is the state of one derivation. The memory is one slice of
// lanes * laneLen blocks, lane after lane.
type filler struct {
	memory  []block
	mode    Mode
	passes  uint32
	lanes   uint32
	laneLen uint32 // q
	segLen  uint32 // q / 4
}

func newFiller(p *Params) *filler {
	// RFC 9106 3.2 step 2: m' = 4 * p * floor(m / 4p).
	segLen := p.Memory / (slices * p.Lanes)
	laneLen := slices * segLen
	return &filler{
		memory:  make([]block, int(laneLen)*int(p.Lanes)),
		mode:    p.Mode,
		passes:  p.Passes,
		lanes:   p.Lanes,
		laneLen: laneLen,
		segLen:  segLen,
	}
}

func (f *filler) at(lane, i uint32) *block {
	return &f.memory[int(lane)*int(f.laneLen)+int(i)]
}

// seed computes the first two blocks of every lane (steps 3 and 4).
func (f *filler) seed(h0 *[blake2b.Size + 8]byte) {
	var b [blockBytes]byte
	for lane := range f.lanes {
		binary.LittleEndian.PutUint32(h0[blake2b.Size+4:], lane)
		for i := range uint32(2) {
			binary.LittleEndian.PutUint32(h0[blake2b.Size:], i)
			longHash(b[:], h0[:])
			dst := f.at(lane, i)
			for j := range dst {
				dst[j] = binary.LittleEndian.Uint64(b[8*j:])
			}
		}
	}
	clear(b[:])
}

// tag XORs the last blocks of the lanes and hashes the result (steps 7 and 8).
func (f *filler) tag(n int) []byte {
	final := *f.at(0, f.laneLen-1)
	for lane := uint32(1); lane < f.lanes; lane++ {
		for i, w := range f.at(lane, f.laneLen-1) {
			final[i] ^= w
		}
	}
	var b [blockBytes]byte
	for i, w := range final {
		binary.LittleEndian.PutUint64(b[8*i:], w)
	}
	out := make([]byte, n)
	longHash(out, b[:])
	clear(final[:])
	clear(b[:])
	return out
}

// fill runs the passes. The segments of one slice are independent of each
// other, so lanes run in parallel and meet at the end of every slice.
func (f *filler) fill() {
	workers := min(int(f.lanes), runtime.GOMAXPROCS(0))
	if f.segLen < minParallelSegment {
		workers = 1
	}
	var wg sync.WaitGroup
	for pass := range f.passes {
		for slice := range uint32(slices) {
			if workers == 1 {
				for lane := range f.lanes {
					f.segment(pass, slice, lane)
				}
				continue
			}
			for w := range workers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for lane := uint32(w); lane < f.lanes; lane += uint32(workers) {
						f.segment(pass, slice, lane)
					}
				}()
			}
			wg.Wait()
		}
	}
}

// segment computes the blocks of one lane within one slice.
func (f *filler) segment(pass, slice, lane uint32) {
	// RFC 9106 3.4.1: Argon2i, and the first half of the first pass of
	// Argon2id, take reference positions from a counter; the rest take them
	// from the previous block.
	independent := f.mode == I || f.mode == ID && pass == 0 && slice < slices/2
	var zero, input, addresses, work block
	if independent {
		input[0] = uint64(pass)
		input[1] = uint64(lane)
		input[2] = uint64(slice)
		input[3] = uint64(len(f.memory))
		input[4] = uint64(f.passes)
		input[5] = uint64(f.mode.y())
	}
	nextAddresses := func() {
		input[6]++
		compress(&addresses, &zero, &input, &work, false)
		compress(&addresses, &zero, &addresses, &work, false)
	}

	start := uint32(0)
	if pass == 0 && slice == 0 {
		start = 2 // the first two blocks come from seed
		if independent {
			nextAddresses()
		}
	}
	for n := start; n < f.segLen; n++ {
		i := slice*f.segLen + n
		prev := i - 1
		if i == 0 {
			prev = f.laneLen - 1
		}
		var j uint64
		if independent {
			if n%blockWords == 0 {
				nextAddresses()
			}
			j = addresses[n%blockWords]
		} else {
			j = f.at(lane, prev)[0]
		}
		refLane, ref := f.reference(pass, slice, lane, n, uint32(j), uint32(j>>32))
		// Passes after the first XOR into the old block (step 6). In the
		// first pass the memory is still zero where it is written.
		compress(f.at(lane, i), f.at(lane, prev), f.at(refLane, ref), &work, pass > 0)
	}
}

// reference maps J1 and J2 to the block to read for the n-th block of a segment
// (RFC 9106 3.4.2).
func (f *filler) reference(pass, slice, lane, n, j1, j2 uint32) (refLane, index uint32) {
	refLane = j2 % f.lanes
	if pass == 0 && slice == 0 {
		refLane = lane
	}
	same := refLane == lane

	// The size of the set W of blocks that may be read, and where it starts.
	var size, start uint32
	if pass == 0 {
		size = slice * f.segLen
	} else {
		size = f.laneLen - f.segLen
		start = (slice + 1) % slices * f.segLen
	}
	if same {
		size += n - 1 // the blocks of this segment, but not the previous one
	} else if n == 0 {
		size--
	}

	x := uint64(j1) * uint64(j1) >> 32
	y := uint64(size) * x >> 32
	z := size - 1 - uint32(y)
	return refLane, uint32((uint64(start) + uint64(z)) % uint64(f.laneLen))
}

// compress is the function G of RFC 9106 3.5. It writes G(x, y) to out, or
// XORs it into out. out may be x or y. q is working space, overwritten.
func compress(out, x, y, q *block, xor bool) {
	for i := range q {
		q[i] = x[i] ^ y[i]
	}
	// P on the eight rows of the 8x8 matrix of 16-byte registers, then on the
	// eight columns.
	for i := 0; i < blockWords; i += 16 {
		permuteRow((*[16]uint64)(q[i:]))
	}
	for i := 0; i < 16; i += 2 {
		permuteColumn(q, i)
	}
	// R = x XOR y is read again rather than kept in a second block. Each word
	// of x and y is read before the same word of out is written.
	if xor {
		for i := range out {
			out[i] ^= x[i] ^ y[i] ^ q[i]
		}
		return
	}
	for i := range out {
		out[i] = x[i] ^ y[i] ^ q[i]
	}
}

// permuteRow is the permutation P of RFC 9106 3.6 on the sixteen words of a row.
func permuteRow(r *[16]uint64) {
	v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15 := r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7], r[8], r[9], r[10], r[11], r[12], r[13], r[14], r[15]
	v0, v4, v8, v12 = mix1(v0, v4, v8, v12)
	v0, v4, v8, v12 = mix2(v0, v4, v8, v12)
	v1, v5, v9, v13 = mix1(v1, v5, v9, v13)
	v1, v5, v9, v13 = mix2(v1, v5, v9, v13)
	v2, v6, v10, v14 = mix1(v2, v6, v10, v14)
	v2, v6, v10, v14 = mix2(v2, v6, v10, v14)
	v3, v7, v11, v15 = mix1(v3, v7, v11, v15)
	v3, v7, v11, v15 = mix2(v3, v7, v11, v15)
	v0, v5, v10, v15 = mix1(v0, v5, v10, v15)
	v0, v5, v10, v15 = mix2(v0, v5, v10, v15)
	v1, v6, v11, v12 = mix1(v1, v6, v11, v12)
	v1, v6, v11, v12 = mix2(v1, v6, v11, v12)
	v2, v7, v8, v13 = mix1(v2, v7, v8, v13)
	v2, v7, v8, v13 = mix2(v2, v7, v8, v13)
	v3, v4, v9, v14 = mix1(v3, v4, v9, v14)
	v3, v4, v9, v14 = mix2(v3, v4, v9, v14)
	r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7], r[8], r[9], r[10], r[11], r[12], r[13], r[14], r[15] = v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15
}

// permuteColumn is P on the column of registers that starts at word c, an even
// number below 16: two words from each row.
func permuteColumn(q *block, c int) {
	c &= 14 // lets the compiler drop the bounds checks
	v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15 := q[c], q[c+1], q[c+16], q[c+17], q[c+32], q[c+33], q[c+48], q[c+49], q[c+64], q[c+65], q[c+80], q[c+81], q[c+96], q[c+97], q[c+112], q[c+113]
	v0, v4, v8, v12 = mix1(v0, v4, v8, v12)
	v0, v4, v8, v12 = mix2(v0, v4, v8, v12)
	v1, v5, v9, v13 = mix1(v1, v5, v9, v13)
	v1, v5, v9, v13 = mix2(v1, v5, v9, v13)
	v2, v6, v10, v14 = mix1(v2, v6, v10, v14)
	v2, v6, v10, v14 = mix2(v2, v6, v10, v14)
	v3, v7, v11, v15 = mix1(v3, v7, v11, v15)
	v3, v7, v11, v15 = mix2(v3, v7, v11, v15)
	v0, v5, v10, v15 = mix1(v0, v5, v10, v15)
	v0, v5, v10, v15 = mix2(v0, v5, v10, v15)
	v1, v6, v11, v12 = mix1(v1, v6, v11, v12)
	v1, v6, v11, v12 = mix2(v1, v6, v11, v12)
	v2, v7, v8, v13 = mix1(v2, v7, v8, v13)
	v2, v7, v8, v13 = mix2(v2, v7, v8, v13)
	v3, v4, v9, v14 = mix1(v3, v4, v9, v14)
	v3, v4, v9, v14 = mix2(v3, v4, v9, v14)
	q[c], q[c+1], q[c+16], q[c+17], q[c+32], q[c+33], q[c+48], q[c+49], q[c+64], q[c+65], q[c+80], q[c+81], q[c+96], q[c+97], q[c+112], q[c+113] = v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15
}

// mix1 and mix2 are the two halves of GB: the BLAKE2b mixing function with a
// multiplication in each addition. They are two so that each is inlined.
func mix1(a, b, c, d uint64) (uint64, uint64, uint64, uint64) {
	a = blaMka(a, b)
	d = bits.RotateLeft64(d^a, -32)
	c = blaMka(c, d)
	b = bits.RotateLeft64(b^c, -24)
	return a, b, c, d
}

func mix2(a, b, c, d uint64) (uint64, uint64, uint64, uint64) {
	a = blaMka(a, b)
	d = bits.RotateLeft64(d^a, -16)
	c = blaMka(c, d)
	b = bits.RotateLeft64(b^c, -63)
	return a, b, c, d
}

func blaMka(a, b uint64) uint64 {
	return a + b + 2*uint64(uint32(a))*uint64(uint32(b))
}
