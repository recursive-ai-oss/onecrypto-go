// Package ed448 implements the Ed448 and Ed448ph signature schemes of
// RFC 8032, shaped like crypto/ed25519.
//
// Keys and signatures are byte strings. A private key is the 57-byte seed of
// RFC 8032 followed by the 57-byte public key.
//
// Signing and key generation run in constant time with respect to the private
// key. Verification handles public values only and does not.
//
// To sign faster, the package remembers the public keys it derived most
// recently, each with a hash of its seed. They stay in memory until other keys
// replace them or the process ends. The seed itself is not kept.
//
// Verification is strict: a public key or R that is not canonically encoded,
// an S that is not below the group order and a public key of small order are
// all refused. The equation is checked without the cofactor, as crypto/ed25519
// does.
//
// The standard library has no Ed448; this code is not part of the Go
// Cryptographic Module and has not had an independent security audit.
package ed448

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/subtle"
	"io"
	"strconv"

	"recursiveai.org/go/onecrypto/internal/errs"
)

// Sizes in bytes.
const (
	PublicKeySize  = 57
	PrivateKeySize = 114
	SignatureSize  = 114
	SeedSize       = 57
	// PreHashSize is the length of the message digest Ed448ph signs.
	PreHashSize = 64
	// MaxContextSize is the longest context.
	MaxContextSize = 255
)

// PublicKey is an encoded Ed448 public key. The type does not imply that the
// bytes are a valid point; verification checks that.
type PublicKey []byte

// Equal reports whether pub and x are the same key.
func (pub PublicKey) Equal(x crypto.PublicKey) bool {
	other, ok := x.(PublicKey)
	return ok && bytes.Equal(pub, other)
}

// PrivateKey is an Ed448 private key: seed followed by public key. It
// implements crypto.Signer.
type PrivateKey []byte

// String does not show the key, so that printing or logging does not leak it.
func (PrivateKey) String() string { return "Ed448 private key" }

// GoString does the same for %#v.
func (v PrivateKey) GoString() string { return v.String() }

// Public returns the [PublicKey] stored in priv, or nil if priv has the wrong
// length.
func (priv PrivateKey) Public() crypto.PublicKey {
	if len(priv) != PrivateKeySize {
		return nil
	}
	return PublicKey(bytes.Clone(priv[SeedSize:]))
}

// Equal reports whether priv and x are the same key, comparing in constant
// time.
func (priv PrivateKey) Equal(x crypto.PrivateKey) bool {
	other, ok := x.(PrivateKey)
	return ok && subtle.ConstantTimeCompare(priv, other) == 1
}

// Seed returns a copy of the seed of priv, the private key of RFC 8032. It
// panics if priv has the wrong length.
func (priv PrivateKey) Seed() []byte {
	if len(priv) != PrivateKeySize {
		panic("ed448: bad private key length: " + strconv.Itoa(len(priv)))
	}
	return bytes.Clone(priv[:SeedSize])
}

// Options selects a variant of Ed448. The zero value, like a nil options
// argument, is Ed448 with an empty context.
type Options struct {
	// Prehashed selects Ed448ph. The message is then its SHAKE256 digest of
	// PreHashSize bytes, not the message itself.
	Prehashed bool
	// Context separates the signatures of one protocol from another's. It is
	// at most MaxContextSize bytes.
	Context string
}

// HashFunc returns zero: the message is never digested with a crypto.Hash.
func (*Options) HashFunc() crypto.Hash { return 0 }

func check(message []byte, opts crypto.SignerOpts) (Options, error) {
	var o Options
	switch opts := opts.(type) {
	case nil:
	case *Options:
		if opts != nil {
			o = *opts
		}
	case crypto.Hash:
		if opts != 0 {
			return o, errs.New(errs.ErrUnsupported, "ed448: the message must not be hashed; use Options for Ed448ph")
		}
	default:
		// Accepting them would silently drop a context they carry.
		return o, errs.New(errs.ErrUnsupported, "ed448: the options must be nil, crypto.Hash(0) or *Options")
	}
	if len(o.Context) > MaxContextSize {
		return o, errs.New(errs.ErrFormat, "ed448: context too long")
	}
	if o.Prehashed && len(message) != PreHashSize {
		return o, errs.New(errs.ErrFormat, "ed448: an Ed448ph message is a digest of 64 bytes")
	}
	return o, nil
}

// Sign signs message with priv. Signatures are deterministic and rand is not
// used. opts may be nil or crypto.Hash(0) for Ed448, or an [*Options]; the
// options of another package are refused rather than losing their context.
func (priv PrivateKey) Sign(rand io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if len(priv) != PrivateKeySize {
		return nil, errs.New(errs.ErrWrongKey, "ed448: bad private key length")
	}
	o, err := check(message, opts)
	if err != nil {
		return nil, err
	}
	return sign(priv[:SeedSize], priv[SeedSize:], message, o.Prehashed, o.Context), nil
}

// GenerateKey makes a key pair. A nil random means crypto/rand.Reader, which
// every use outside tests should keep.
func GenerateKey(random io.Reader) (PublicKey, PrivateKey, error) {
	if random == nil {
		random = rand.Reader
	}
	seed := make([]byte, SeedSize)
	if _, err := io.ReadFull(random, seed); err != nil {
		return nil, nil, err
	}
	priv := NewKeyFromSeed(seed)
	clear(seed)
	return priv.Public().(PublicKey), priv, nil
}

// NewKeyFromSeed returns the private key of a seed. As in crypto/ed25519 it
// panics if the seed is not SeedSize bytes, so check the length of a seed that
// comes from outside.
func NewKeyFromSeed(seed []byte) PrivateKey {
	if len(seed) != SeedSize {
		panic("ed448: bad seed length: " + strconv.Itoa(len(seed)))
	}
	priv := make(PrivateKey, PrivateKeySize)
	copy(priv, seed)
	copy(priv[SeedSize:], publicKey(seed))
	return priv
}

// Sign signs message with Ed448 and an empty context. It panics if priv is not
// PrivateKeySize bytes.
func Sign(priv PrivateKey, message []byte) []byte {
	if len(priv) != PrivateKeySize {
		panic("ed448: bad private key length: " + strconv.Itoa(len(priv)))
	}
	return sign(priv[:SeedSize], priv[SeedSize:], message, false, "")
}

// Verify reports whether sig is an Ed448 signature of message with an empty
// context by pub. Input of any length is allowed.
func Verify(pub PublicKey, message, sig []byte) bool {
	return verify(pub, message, sig, false, "")
}

// VerifyWithOptions checks a signature of the variant opts selects. It returns
// nil if the signature is valid, an error matching onecrypto.ErrTampered if it
// is not, and another error if the options or the message do not suit the
// variant.
func VerifyWithOptions(pub PublicKey, message, sig []byte, opts *Options) error {
	o, err := check(message, opts)
	if err != nil {
		return err
	}
	if !verify(pub, message, sig, o.Prehashed, o.Context) {
		return errs.New(errs.ErrTampered, "ed448: invalid signature")
	}
	return nil
}
