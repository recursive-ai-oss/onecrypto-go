// Package bcryptpbkdf is bcrypt_pbkdf, the key derivation of passphrase
// protected OpenSSH private keys ("bcrypt" in OpenSSH's PROTOCOL.key): PBKDF2
// with SHA-512 and a bcrypt-like hash built on Blowfish in place of HMAC, with
// the output bytes of the blocks interleaved.
//
// Blowfish indexes its S-boxes with data derived from the passphrase, so the
// derivation is not constant time. No branch or loop bound depends on it.
package bcryptpbkdf

import (
	"crypto/sha512"
	"encoding/binary"
	"fmt"

	"recursiveai.org/go/onecrypto/internal/blowfish"
	"recursiveai.org/go/onecrypto/internal/errs"
)

const (
	// DefaultMaxRounds bounds the cost of a derivation whose round count comes
	// from a file. OpenSSH writes 16 to 24.
	DefaultMaxRounds = 4096
	// MaxKeyLen is the longest output, in bytes.
	MaxKeyLen = 1024

	maxSaltLen = 1 << 20
	hashSize   = 32
)

var (
	// ErrParams reports an input the function does not take.
	ErrParams = errs.New(errs.ErrFormat, "bcrypt-pbkdf: invalid parameters")
	// ErrLimit reports a round count above the limit.
	ErrLimit = errs.New(errs.ErrLimit, "bcrypt-pbkdf: too many rounds")
)

// LimitError reports a round count above the limit. It matches ErrLimit.
type LimitError struct{ Rounds, Max uint32 }

// Error implements the error interface.
func (e *LimitError) Error() string {
	return fmt.Sprintf("%v: %d, limit %d", ErrLimit, e.Rounds, e.Max)
}

// Unwrap returns ErrLimit.
func (e *LimitError) Unwrap() error { return ErrLimit }

// Limits bounds the cost of a derivation; a zero field means the default.
type Limits struct{ MaxRounds uint32 }

// Key derives keyLen bytes, 1 to MaxKeyLen, from password and salt, neither of
// which may be empty.
func (l Limits) Key(password, salt []byte, rounds uint32, keyLen int) ([]byte, error) {
	if l.MaxRounds == 0 {
		l.MaxRounds = DefaultMaxRounds
	}
	switch {
	case rounds < 1:
		return nil, fmt.Errorf("%w: rounds must be at least 1", ErrParams)
	case len(password) == 0:
		return nil, fmt.Errorf("%w: empty password", ErrParams)
	case len(salt) == 0 || len(salt) > maxSaltLen:
		return nil, fmt.Errorf("%w: salt length", ErrParams)
	case keyLen < 1 || keyLen > MaxKeyLen:
		return nil, fmt.Errorf("%w: key length must be 1 to %d", ErrParams, MaxKeyLen)
	case rounds > l.MaxRounds:
		return nil, &LimitError{Rounds: rounds, Max: l.MaxRounds}
	}

	hashedPassword := sha512.Sum512(password)
	defer clear(hashedPassword[:])
	// Each block supplies every stride-th byte of the key.
	stride := (keyLen + hashSize - 1) / hashSize
	key := make([]byte, keyLen)
	for block := range stride {
		h := sha512.New()
		h.Write(salt)
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(block)+1))
		var hashedSalt [sha512.Size]byte
		h.Sum(hashedSalt[:0])

		var u, out [hashSize]byte
		hash(&u, hashedPassword[:], hashedSalt[:])
		out = u
		for range rounds - 1 {
			hashedSalt = sha512.Sum512(u[:])
			hash(&u, hashedPassword[:], hashedSalt[:])
			for i := range out {
				out[i] ^= u[i]
			}
		}
		for i, dst := 0, block; dst < keyLen; i, dst = i+1, dst+stride {
			key[dst] = out[i]
		}
		clear(u[:])
		clear(out[:])
	}
	return key, nil
}

// magic is the text bcrypt_pbkdf encrypts; it is exactly one hash long.
const magic = "OxychromaticBlowfishSwatDynamite"

// hash is bcrypt_hash: the expensive Blowfish key setup of bcrypt, keyed with
// the hashed password and salt, then 64 encryptions of a constant.
func hash(out *[hashSize]byte, password, salt []byte) {
	c := blowfish.NewState()
	c.Expand(salt, password)
	for range 64 {
		c.Expand(nil, salt)
		c.Expand(nil, password)
	}
	var w [hashSize / 4]uint32
	for i := range w {
		w[i] = binary.BigEndian.Uint32([]byte(magic[4*i:]))
	}
	for i := 0; i < len(w); i += 2 {
		for range 64 {
			w[i], w[i+1] = c.EncryptWords(w[i], w[i+1])
		}
	}
	for i, v := range w {
		binary.LittleEndian.PutUint32(out[4*i:], v)
	}
	*c = blowfish.Cipher{}
}
