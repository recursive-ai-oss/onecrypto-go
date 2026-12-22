// Package argon2 implements the Argon2 password hashing and key derivation
// function of RFC 9106: Argon2id, Argon2i and Argon2d, version 0x13.
//
// Cost parameters often come from a file or a message that someone else wrote,
// so every derivation is bounded by [Limits], checked before any memory is
// allocated.
//
//	key, err := argon2.Key(password, salt, argon2.Params{
//		Passes: 3, Memory: 64 << 10, Lanes: 4, // 64 MiB
//	}, 32)
//
// # Side channels
//
// Argon2i chooses the memory blocks it reads from public counters only, so its
// memory access pattern does not depend on the password. Argon2d chooses them
// from the data it computes, and so does Argon2id after the first half of the
// first pass: that is the definition of those variants (RFC 9106 3.4), and it
// lets an observer of the cache or of memory timing learn something about the
// password. No branch or early exit depends on the password in Argon2i. In the
// other two, choosing a block also branches and divides on values computed
// from it.
//
// The working memory is cleared before a derivation returns. A garbage
// collected runtime cannot promise that no other copy of a secret survives.
package argon2

import (
	"encoding/binary"
	"fmt"
	"math"
	"strconv"

	"recursiveai.org/go/onecrypto/internal/blake2b"
	"recursiveai.org/go/onecrypto/internal/errs"
)

// Version is the Argon2 version this package computes (RFC 9106 3.1). The
// obsolete version 0x10 is not supported.
const Version = 0x13

// Mode selects the Argon2 variant.
type Mode uint8

// The variants. The zero value is Argon2id, the one RFC 9106 4 recommends.
// These values are not the type octet y of the specification.
const (
	ID Mode = iota // Argon2id
	I              // Argon2i
	D              // Argon2d
)

// String returns the name of the variant.
func (m Mode) String() string {
	switch m {
	case ID:
		return "argon2id"
	case I:
		return "argon2i"
	case D:
		return "argon2d"
	}
	return "Mode(" + strconv.Itoa(int(m)) + ")"
}

// y returns the type number of RFC 9106 3.1.
func (m Mode) y() uint32 {
	switch m {
	case I:
		return 1
	case D:
		return 0
	}
	return 2
}

// Params are the inputs of a derivation besides the password, the salt and the
// output length. Passes, Memory and Lanes have no defaults and must be set.
type Params struct {
	Mode   Mode   // variant; the zero value is Argon2id
	Passes uint32 // t, the number of passes over the memory, at least 1
	Memory uint32 // m, the memory in KiB, at least 8 * Lanes
	Lanes  uint32 // p, the degree of parallelism, 1 to 2^24-1
	Secret []byte // K, an optional secret key (pepper)
	Data   []byte // X, optional associated data
}

// String shows the variant and cost parameters, never Secret or Data.
func (p Params) String() string {
	return fmt.Sprintf("%s m=%d t=%d p=%d", p.Mode, p.Memory, p.Passes, p.Lanes)
}

// GoString does the same for %#v.
func (p Params) GoString() string { return p.String() }

// Limits bounds the cost of a derivation. A zero field means the default, so
// the zero Limits is the default policy and a caller raises or lowers only the
// fields it names.
//
// Running time grows with Passes times Memory, which MaxWork bounds: each
// factor alone may be within its limit while the product is not. A program that
// derives keys from untrusted parameters under load should set limits close to
// what it expects.
type Limits struct {
	MaxPasses uint32 // default DefaultMaxPasses
	MaxMemory uint32 // in KiB; default DefaultMaxMemory
	MaxLanes  uint32 // default DefaultMaxLanes
	MaxKeyLen int    // in bytes; default DefaultMaxKeyLen
	MaxWork   uint64 // Passes times Memory in KiB; default DefaultMaxWork
}

// The default limits.
const (
	DefaultMaxPasses = 64
	// DefaultMaxMemory is 2 GiB in KiB, the memory of the first parameter
	// choice of RFC 9106 4.
	DefaultMaxMemory = 1 << 21
	DefaultMaxLanes  = 64
	DefaultMaxKeyLen = 1024
	// DefaultMaxWork, in passes times KiB, is four passes over 2 GiB or 128
	// over 64 MiB.
	DefaultMaxWork = 1 << 23
)

var (
	// ErrParams reports parameters that RFC 9106 does not allow. It matches
	// onecrypto.ErrFormat.
	ErrParams = errs.New(errs.ErrFormat, "argon2: invalid parameters")
	// ErrLimit reports parameters that are valid but exceed a limit. It
	// matches onecrypto.ErrLimit.
	ErrLimit = errs.New(errs.ErrLimit, "argon2: limit exceeded")
)

// LimitError says which limit a derivation exceeded. It matches ErrLimit and
// onecrypto.ErrLimit.
type LimitError struct {
	Mode  Mode   // the variant asked for
	Param string // "passes", "memory", "lanes", "work" or "key length"
	Value uint64 // the value asked for
	Max   uint64 // the limit in force
}

// Error implements the error interface.
func (e *LimitError) Error() string {
	return fmt.Sprintf("%s: %s %d exceeds the limit of %d", e.Mode, e.Param, e.Value, e.Max)
}

// Is reports whether target is ErrLimit or onecrypto.ErrLimit.
func (e *LimitError) Is(target error) bool { return target == ErrLimit || target == errs.ErrLimit }

// Key derives keyLen bytes from password and salt under the default limits.
// See [Limits.Key].
func Key(password, salt []byte, p Params, keyLen int) ([]byte, error) {
	return Limits{}.Key(password, salt, p, keyLen)
}

// Key derives keyLen bytes (at least 4) from password and salt.
//
// It returns an error matching [ErrParams] for parameters outside RFC 9106 3.1
// and a [*LimitError] for parameters above a limit, in both cases before
// allocating. Any salt length the RFC allows is accepted; use 16 random bytes
// for new data. Memory is rounded down to a multiple of 4 * Lanes, as the RFC
// requires.
//
// A derivation allocates Memory KiB. The Go runtime ends the process if the
// system cannot provide it, so keep MaxMemory within what the machine has.
// With more than one lane, the work is spread over up to GOMAXPROCS
// goroutines; the result does not depend on how many.
//
// To check a password, derive again and compare with
// [crypto/subtle.ConstantTimeCompare].
func (l Limits) Key(password, salt []byte, p Params, keyLen int) ([]byte, error) {
	if err := l.check(password, salt, &p, keyLen); err != nil {
		return nil, err
	}
	h0 := initialHash(password, salt, &p, keyLen)
	f := newFiller(&p)
	f.seed(&h0)
	clear(h0[:])
	f.fill()
	out := f.tag(keyLen)
	clear(f.memory)
	return out, nil
}

func (l Limits) check(password, salt []byte, p *Params, keyLen int) error {
	if l.MaxPasses == 0 {
		l.MaxPasses = DefaultMaxPasses
	}
	if l.MaxMemory == 0 {
		l.MaxMemory = DefaultMaxMemory
	}
	if l.MaxLanes == 0 {
		l.MaxLanes = DefaultMaxLanes
	}
	if l.MaxKeyLen == 0 {
		l.MaxKeyLen = DefaultMaxKeyLen
	}
	if l.MaxWork == 0 {
		l.MaxWork = DefaultMaxWork
	}
	switch {
	case p.Mode > D:
		return fmt.Errorf("%w: unknown mode %d", ErrParams, p.Mode)
	case p.Passes < 1:
		return fmt.Errorf("%w: passes must be at least 1", ErrParams)
	case p.Lanes < 1 || p.Lanes > 1<<24-1:
		return fmt.Errorf("%w: lanes must be 1 to 2^24-1", ErrParams)
	case uint64(p.Memory) < 8*uint64(p.Lanes):
		return fmt.Errorf("%w: memory must be at least 8 KiB per lane", ErrParams)
	case keyLen < 4 || uint64(keyLen) > math.MaxUint32:
		return fmt.Errorf("%w: key length must be 4 to 2^32-1", ErrParams)
	}
	for _, in := range [...][]byte{password, salt, p.Secret, p.Data} {
		if uint64(len(in)) > math.MaxUint32 {
			return fmt.Errorf("%w: input longer than 2^32-1 bytes", ErrParams)
		}
	}
	switch {
	case p.Passes > l.MaxPasses:
		return &LimitError{p.Mode, "passes", uint64(p.Passes), uint64(l.MaxPasses)}
	case p.Memory > l.MaxMemory:
		return &LimitError{p.Mode, "memory", uint64(p.Memory), uint64(l.MaxMemory)}
	case p.Lanes > l.MaxLanes:
		return &LimitError{p.Mode, "lanes", uint64(p.Lanes), uint64(l.MaxLanes)}
	case uint64(p.Passes)*uint64(p.Memory) > l.MaxWork:
		return &LimitError{p.Mode, "work", uint64(p.Passes) * uint64(p.Memory), l.MaxWork}
	case keyLen > l.MaxKeyLen:
		return &LimitError{p.Mode, "key length", uint64(keyLen), uint64(max(l.MaxKeyLen, 0))}
	}
	// On 32-bit systems the address space is the tighter bound.
	if maxKiB := uint64(math.MaxInt) / blockBytes; uint64(p.Memory) > maxKiB {
		return &LimitError{p.Mode, "memory", uint64(p.Memory), maxKiB}
	}
	return nil
}

// initialHash computes H_0 (RFC 9106 3.2 step 1). The 8 spare bytes are where
// seed appends the block and lane numbers.
func initialHash(password, salt []byte, p *Params, keyLen int) (h0 [blake2b.Size + 8]byte) {
	h := blake2b.New(blake2b.Size, nil)
	var b [4]byte
	word := func(v uint32) {
		binary.LittleEndian.PutUint32(b[:], v)
		h.Write(b[:])
	}
	word(p.Lanes)
	word(uint32(keyLen))
	word(p.Memory)
	word(p.Passes)
	word(Version)
	word(p.Mode.y())
	for _, in := range [...][]byte{password, salt, p.Secret, p.Data} {
		word(uint32(len(in)))
		h.Write(in)
	}
	h.Sum(h0[:0])
	return h0
}

// longHash is the variable-length hash H' of RFC 9106 3.3; it fills out.
func longHash(out, in []byte) {
	var prefix [4]byte
	binary.LittleEndian.PutUint32(prefix[:], uint32(len(out)))
	h := blake2b.New(min(len(out), blake2b.Size), nil)
	h.Write(prefix[:])
	h.Write(in)
	if len(out) <= blake2b.Size {
		h.Sum(out[:0])
		return
	}
	var v [blake2b.Size]byte
	h.Sum(v[:0])
	copy(out, v[:32])
	out = out[32:]
	for len(out) > blake2b.Size {
		h.Reset()
		h.Write(v[:])
		h.Sum(v[:0])
		copy(out, v[:32])
		out = out[32:]
	}
	last := blake2b.New(len(out), nil)
	last.Write(v[:])
	last.Sum(out[:0])
}
