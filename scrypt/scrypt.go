// Package scrypt implements the scrypt password-based key derivation function of
// RFC 7914.
//
// Cost parameters often come from a file or a message that someone else wrote,
// so every derivation is bounded by [Limits], checked before any memory is
// allocated.
//
//	key, err := scrypt.Key(password, salt, scrypt.Params{N: 1 << 17, R: 8, P: 1}, 32)
//
// # Side channels
//
// scrypt chooses the memory blocks it reads from the data it computes, which
// comes from the password: that is what makes it memory-hard (RFC 7914 5), and
// it lets an observer of the cache or of memory timing learn something about the
// password. No branch or early exit depends on the password.
//
// The working memory is cleared before a derivation returns. A garbage
// collected runtime cannot promise that no other copy of a secret survives.
package scrypt

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"math/bits"

	"recursiveai.org/go/onecrypto/internal/errs"
)

// Params are the cost parameters of RFC 7914 2. None has a default.
type Params struct {
	N int // CPU and memory cost: a power of two above 1, below 2^(16*R)
	R int // block size, at least 1
	P int // parallelization, at least 1; R*P must be below 2^30
}

// Limits bounds the cost of a derivation. A zero field means the default, so the
// zero Limits is the default policy and a caller raises or lowers only the
// fields it names.
type Limits struct {
	MaxMemory uint32 // of the working memory, in KiB; default DefaultMaxMemory
	MaxWork   uint64 // N*R*P, which the running time grows with; default DefaultMaxWork
	MaxKeyLen int    // in bytes; default DefaultMaxKeyLen
}

// The default limits.
const (
	DefaultMaxMemory = 1 << 21 // 2 GiB
	DefaultMaxWork   = 1 << 26 // eight times N = 2^20, R = 8
	DefaultMaxKeyLen = 1024
)

var (
	// ErrParams reports parameters that RFC 7914 does not allow. It matches
	// onecrypto.ErrFormat.
	ErrParams = errs.New(errs.ErrFormat, "scrypt: invalid parameters")
	// ErrLimit reports parameters that are valid but exceed a limit. It
	// matches onecrypto.ErrLimit.
	ErrLimit = errs.New(errs.ErrLimit, "scrypt: limit exceeded")
)

// LimitError says which limit a derivation exceeded. It matches ErrLimit and
// onecrypto.ErrLimit.
type LimitError struct {
	Param string // "memory", "work" or "key length"
	Value uint64 // the value asked for, math.MaxUint64 if it does not fit
	Max   uint64 // the limit in force
}

// Error implements the error interface.
func (e *LimitError) Error() string {
	return fmt.Sprintf("scrypt: %s %d exceeds the limit of %d", e.Param, e.Value, e.Max)
}

// Is reports whether target is ErrLimit or onecrypto.ErrLimit.
func (e *LimitError) Is(target error) bool { return target == ErrLimit || target == errs.ErrLimit }

// Key derives keyLen bytes from password and salt under the default limits. See
// [Limits.Key].
func Key(password, salt []byte, p Params, keyLen int) ([]byte, error) {
	return Limits{}.Key(password, salt, p, keyLen)
}

// Key derives keyLen bytes (at least 1) from password and salt.
//
// It returns an error matching [ErrParams] for parameters outside RFC 7914 and
// a [*LimitError] for parameters above a limit, in both cases before
// allocating. Use a random salt of 16 bytes for new data.
//
// A derivation allocates about 128*R*(N+P) bytes and runs on the calling
// goroutine. To check a password, derive again and compare with
// [crypto/subtle.ConstantTimeCompare].
func (l Limits) Key(password, salt []byte, p Params, keyLen int) ([]byte, error) {
	if err := l.check(p, keyLen); err != nil {
		return nil, err
	}
	// PBKDF2 fails here only where the Go runtime enforces FIPS 140-3.
	b, err := pbkdf2.Key(sha256.New, string(password), salt, 1, 128*p.R*p.P)
	if err != nil {
		return nil, errs.Wrap(errs.ErrPolicy, "scrypt", err)
	}
	words := 32 * p.R
	x, y := make([]uint32, words), make([]uint32, words)
	v := make([]uint32, words*p.N)
	for i := range p.P {
		romix(b[128*p.R*i:][:128*p.R], x, y, v)
	}
	out, err := pbkdf2.Key(sha256.New, string(password), b, 1, keyLen)
	clear(b)
	clear(x)
	clear(y)
	clear(v)
	if err != nil {
		return nil, errs.Wrap(errs.ErrPolicy, "scrypt", err)
	}
	return out, nil
}

// product returns a*b, or the largest number if that overflows.
func product(a, b uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	if hi != 0 {
		return math.MaxUint64
	}
	return lo
}

func (l Limits) check(p Params, keyLen int) error {
	if l.MaxMemory == 0 {
		l.MaxMemory = DefaultMaxMemory
	}
	if l.MaxWork == 0 {
		l.MaxWork = DefaultMaxWork
	}
	if l.MaxKeyLen == 0 {
		l.MaxKeyLen = DefaultMaxKeyLen
	}
	switch {
	case p.N < 2 || p.N&(p.N-1) != 0:
		return fmt.Errorf("%w: N must be a power of two above 1", ErrParams)
	case p.R < 1 || p.P < 1:
		return fmt.Errorf("%w: R and P must be at least 1", ErrParams)
	case product(uint64(p.R), uint64(p.P)) >= 1<<30:
		return fmt.Errorf("%w: R*P must be below 2^30", ErrParams)
	case p.R < 4 && uint64(p.N) >= 1<<(16*p.R):
		return fmt.Errorf("%w: N must be below 2^(16*R)", ErrParams)
	case keyLen < 1 || uint64(keyLen) > math.MaxUint32*sha256.Size:
		return fmt.Errorf("%w: key length out of range", ErrParams)
	}
	work := product(uint64(p.N), uint64(p.R)*uint64(p.P))
	// B takes 128*R*P bytes, V 128*R*N, and X and Y 256*R. N and P are
	// below 2^63, so their sum does not overflow.
	bytes := product(128*uint64(p.R), uint64(p.N)+uint64(p.P)+2)
	kib := bytes/1024 + min(bytes%1024, 1)
	// On 32-bit systems the address space is the tighter bound.
	maxKiB := min(uint64(l.MaxMemory), uint64(math.MaxInt)/1024)
	switch {
	case work > l.MaxWork:
		return &LimitError{"work", work, l.MaxWork}
	case kib > maxKiB:
		return &LimitError{"memory", kib, maxKiB}
	case keyLen > l.MaxKeyLen:
		return &LimitError{"key length", uint64(keyLen), uint64(max(l.MaxKeyLen, 0))}
	}
	return nil
}

// romix is scryptROMix (RFC 7914 5) on the 128*r bytes of b, in place. x and y
// hold one block of 32*r words and v holds N of them.
func romix(b []byte, x, y, v []uint32) {
	for i := range x {
		x[i] = binary.LittleEndian.Uint32(b[4*i:])
	}
	words := len(x)
	n := len(v) / words
	for i := range n {
		copy(v[i*words:], x)
		blockMix(y, x)
		x, y = y, x
	}
	for range n {
		// Integerify: N is a power of two no larger than 2^32 here, or its
		// memory would not fit under any limit, so one or two words suffice.
		last := x[words-16:]
		j := int((uint64(last[0]) | uint64(last[1])<<32) & uint64(n-1))
		for k, w := range v[j*words:][:words] {
			x[k] ^= w
		}
		blockMix(y, x)
		x, y = y, x
	}
	for i, w := range x {
		binary.LittleEndian.PutUint32(b[4*i:], w)
	}
}

// blockMix is scryptBlockMix (RFC 7914 4): in and out hold 2r blocks of 16
// words, and the results for even blocks go to the first half of out.
func blockMix(out, in []uint32) {
	half := len(in) / 2
	t := [16]uint32(in[len(in)-16:])
	for i := 0; i < len(in); i += 16 {
		for k, w := range in[i:][:16] {
			t[k] ^= w
		}
		salsa8(&t)
		j := i / 2
		if i&16 != 0 {
			j = half + (i-16)/2
		}
		copy(out[j:], t[:])
	}
}

// salsa8 is the Salsa20/8 core (RFC 7914 3).
func salsa8(b *[16]uint32) {
	x0, x1, x2, x3 := b[0], b[1], b[2], b[3]
	x4, x5, x6, x7 := b[4], b[5], b[6], b[7]
	x8, x9, x10, x11 := b[8], b[9], b[10], b[11]
	x12, x13, x14, x15 := b[12], b[13], b[14], b[15]
	for range 4 {
		x4, x8, x12, x0 = salsaQuarter(x0, x4, x8, x12)
		x9, x13, x1, x5 = salsaQuarter(x5, x9, x13, x1)
		x14, x2, x6, x10 = salsaQuarter(x10, x14, x2, x6)
		x3, x7, x11, x15 = salsaQuarter(x15, x3, x7, x11)

		x1, x2, x3, x0 = salsaQuarter(x0, x1, x2, x3)
		x6, x7, x4, x5 = salsaQuarter(x5, x6, x7, x4)
		x11, x8, x9, x10 = salsaQuarter(x10, x11, x8, x9)
		x12, x13, x14, x15 = salsaQuarter(x15, x12, x13, x14)
	}
	b[0] += x0
	b[1] += x1
	b[2] += x2
	b[3] += x3
	b[4] += x4
	b[5] += x5
	b[6] += x6
	b[7] += x7
	b[8] += x8
	b[9] += x9
	b[10] += x10
	b[11] += x11
	b[12] += x12
	b[13] += x13
	b[14] += x14
	b[15] += x15
}

// salsaQuarter updates b, c, d and a in turn and returns them in that order.
func salsaQuarter(a, b, c, d uint32) (uint32, uint32, uint32, uint32) {
	b ^= bits.RotateLeft32(a+d, 7)
	c ^= bits.RotateLeft32(b+a, 9)
	d ^= bits.RotateLeft32(c+b, 13)
	a ^= bits.RotateLeft32(d+c, 18)
	return b, c, d, a
}
