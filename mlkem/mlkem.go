// Package mlkem implements the ML-KEM key encapsulation mechanism of FIPS 203
// for all three parameter sets, with keys held as seeds or in the expanded
// decapsulation key encoding.
//
// For ML-KEM-768 and ML-KEM-1024, keys made from a seed and encapsulation keys
// are served by crypto/mlkem. ML-KEM-512, keys imported in the expanded
// encoding and derandomized encapsulation use this module's own code, which
// runs in constant time with respect to secrets but is not part of the Go
// Cryptographic Module and has not had an independent security audit.
//
// The types here serve all three sets; keys of crypto/mlkem are also accepted
// where this module takes a key agreement key.
package mlkem

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/subtle"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/mlkembackend"
	"recursiveai.org/go/onecrypto/internal/mlkemcore"
)

const (
	// SharedKeySize is the size of a shared key.
	SharedKeySize = 32
	// SeedSize is the size of a decapsulation key seed, d || z.
	SeedSize = mlkemcore.SeedSize
	// MessageSize is the size of the input of derandomized encapsulation.
	MessageSize = 32
)

// Parameters is one of the parameter sets. Obtain it from [MLKEM512],
// [MLKEM768] or [MLKEM1024]; the zero value is not usable.
type Parameters struct {
	name string
	core mlkemcore.Params
}

var (
	mlkem512  = &Parameters{"ML-KEM-512", mlkemcore.P512}
	mlkem768  = &Parameters{"ML-KEM-768", mlkemcore.P768}
	mlkem1024 = &Parameters{"ML-KEM-1024", mlkemcore.P1024}
)

// MLKEM512 returns the ML-KEM-512 parameter set (security category 1).
func MLKEM512() *Parameters { return mlkem512 }

// MLKEM768 returns the ML-KEM-768 parameter set (security category 3).
func MLKEM768() *Parameters { return mlkem768 }

// MLKEM1024 returns the ML-KEM-1024 parameter set (security category 5).
func MLKEM1024() *Parameters { return mlkem1024 }

// String returns the name FIPS 203 gives the set, such as "ML-KEM-768".
func (p *Parameters) String() string { return p.name }

// EncapsulationKeySize is the length of an encoded encapsulation key.
func (p *Parameters) EncapsulationKeySize() int { return p.core.EncapsulationKeySize() }

// ExpandedKeySize is the length of the expanded decapsulation key encoding.
func (p *Parameters) ExpandedKeySize() int { return p.core.DecapsulationKeySize() }

// CiphertextSize is the length of a ciphertext.
func (p *Parameters) CiphertextSize() int { return p.core.CiphertextSize() }

func (p *Parameters) check() error {
	if p == nil || p.name == "" {
		return errs.New(errs.ErrUnsupported, "mlkem: no parameter set")
	}
	return nil
}

var (
	errEncapsulationKey = errs.New(errs.ErrFormat, "mlkem: invalid encapsulation key")
	errDecapsulationKey = errs.New(errs.ErrFormat, "mlkem: invalid decapsulation key")
	errSeed             = errs.New(errs.ErrFormat, "mlkem: a seed is 64 bytes")
	errMismatch         = errs.New(errs.ErrFormat, "mlkem: the seed and the expanded key do not match")
	errCiphertext       = errs.New(errs.ErrFormat, "mlkem: wrong ciphertext length")
)

// EncapsulationKey is a public key. It is safe for concurrent use.
type EncapsulationKey struct {
	params  *Parameters
	enc     []byte
	backend mlkembackend.Encapsulator
}

// NewEncapsulationKey parses an encoded encapsulation key. It refuses, with an
// error matching onecrypto.ErrFormat, a wrong length and an encoding that
// fails the modulus check of FIPS 203 section 7.2.
func NewEncapsulationKey(params *Parameters, encoding []byte) (*EncapsulationKey, error) {
	if err := params.check(); err != nil {
		return nil, err
	}
	b, ok := mlkembackend.NewEncapsulator(params.core, encoding)
	if !ok {
		return nil, errEncapsulationKey
	}
	return &EncapsulationKey{params, bytes.Clone(encoding), b}, nil
}

// Parameters returns the parameter set of the key.
func (ek *EncapsulationKey) Parameters() *Parameters { return ek.params }

// Bytes returns the encoding of the key.
func (ek *EncapsulationKey) Bytes() []byte { return bytes.Clone(ek.enc) }

// Equal reports whether ek and x are the same key.
func (ek *EncapsulationKey) Equal(x crypto.PublicKey) bool {
	o, ok := x.(*EncapsulationKey)
	return ok && o != nil && ek.params == o.params && bytes.Equal(ek.enc, o.enc)
}

// Encapsulate makes a shared key and the ciphertext that carries it to the
// holder of the decapsulation key, with randomness from crypto/rand.
func (ek *EncapsulationKey) Encapsulate() (sharedKey, ciphertext []byte) {
	return ek.backend.Encapsulate()
}

// EncapsulateDerandomized encapsulates with the message m in place of random
// bytes, the ML-KEM.Encaps_internal of FIPS 203. It exists for known-answer
// tests only: a repeated or guessable m gives away the shared key. It fails if
// m is not MessageSize bytes.
func (ek *EncapsulationKey) EncapsulateDerandomized(m []byte) (sharedKey, ciphertext []byte, err error) {
	if len(m) != MessageSize {
		return nil, nil, errs.New(errs.ErrFormat, "mlkem: the message is 32 bytes")
	}
	k, ok := mlkemcore.ParsePublicKey(ek.params.core, ek.enc)
	if !ok {
		return nil, nil, errEncapsulationKey
	}
	sharedKey, ciphertext = k.Encapsulate(m)
	return sharedKey, ciphertext, nil
}

// DecapsulationKey is a private key. It is safe for concurrent use. It has the
// method set of onecrypto.KeyAgreer.
type DecapsulationKey struct {
	ek      *EncapsulationKey
	seed    []byte // nil for a key imported in expanded form
	backend mlkembackend.Decapsulator
}

// String does not show the key, so that printing or logging does not leak it.
func (DecapsulationKey) String() string { return "ML-KEM decapsulation key" }

// GoString does the same for %#v.
func (v DecapsulationKey) GoString() string { return v.String() }

// GenerateKey makes a new key from crypto/rand.
func GenerateKey(params *Parameters) (*DecapsulationKey, error) {
	var seed [SeedSize]byte
	rand.Read(seed[:])
	return NewDecapsulationKey(params, seed[:])
}

// NewDecapsulationKey returns the key of a 64-byte seed d || z, the form
// FIPS 203 recommends for storage.
func NewDecapsulationKey(params *Parameters, seed []byte) (*DecapsulationKey, error) {
	if err := params.check(); err != nil {
		return nil, err
	}
	b, enc, ok := mlkembackend.NewDecapsulator(params.core, seed)
	if !ok {
		return nil, errSeed
	}
	ek, err := NewEncapsulationKey(params, enc)
	if err != nil {
		return nil, err
	}
	return &DecapsulationKey{ek, bytes.Clone(seed), b}, nil
}

// NewDecapsulationKeyFromExpanded parses the expanded decapsulation key
// encoding of FIPS 203. It applies the length and hash checks of section 7.3
// and the modulus check to the encapsulation key inside. Damage to the secret
// vector cannot be detected without the seed: such a key decapsulates to the
// wrong shared key.
func NewDecapsulationKeyFromExpanded(params *Parameters, expanded []byte) (*DecapsulationKey, error) {
	if err := params.check(); err != nil {
		return nil, err
	}
	k, ok := mlkemcore.ParsePrivateKey(params.core, expanded)
	if !ok {
		return nil, errDecapsulationKey
	}
	ek, err := NewEncapsulationKey(params, k.PublicKey().Bytes())
	if err != nil {
		return nil, err
	}
	return &DecapsulationKey{ek: ek, backend: mlkembackend.Expanded{Key: k}}, nil
}

// NewDecapsulationKeyFromBoth is for encodings that carry the seed and the
// expanded key. It refuses them if the expanded key is not the one the seed
// gives.
func NewDecapsulationKeyFromBoth(params *Parameters, seed, expanded []byte) (*DecapsulationKey, error) {
	dk, err := NewDecapsulationKey(params, seed)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(dk.Expanded(), expanded) != 1 {
		return nil, errMismatch
	}
	return dk, nil
}

// Parameters returns the parameter set of the key.
func (dk *DecapsulationKey) Parameters() *Parameters { return dk.ek.params }

// EncapsulationKey returns the public key.
func (dk *DecapsulationKey) EncapsulationKey() *EncapsulationKey { return dk.ek }

// Public returns the public key, an [*EncapsulationKey].
func (dk *DecapsulationKey) Public() crypto.PublicKey { return dk.ek }

// Seed returns a copy of the seed d || z, or nil if the key was imported in
// expanded form, which does not determine it. The result is secret.
func (dk *DecapsulationKey) Seed() []byte { return bytes.Clone(dk.seed) }

// Expanded returns the expanded decapsulation key encoding. The result is
// secret.
func (dk *DecapsulationKey) Expanded() []byte {
	if e, ok := dk.backend.(mlkembackend.Expanded); ok {
		return e.Key.Bytes()
	}
	return mlkemcore.NewPrivateKey(dk.ek.params.core, dk.seed).Bytes()
}

// Equal reports whether dk and x are the same key, comparing in constant time.
func (dk *DecapsulationKey) Equal(x crypto.PrivateKey) bool {
	o, ok := x.(*DecapsulationKey)
	return ok && o != nil && dk.ek.params == o.ek.params &&
		subtle.ConstantTimeCompare(dk.Expanded(), o.Expanded()) == 1
}

// Decapsulate returns the shared key of a ciphertext. The only error is a
// wrong length. A ciphertext that was altered or made for another key returns
// an unrelated shared key and no error, the implicit rejection of FIPS 203: the
// mistake shows when whatever the key protects fails to authenticate.
func (dk *DecapsulationKey) Decapsulate(ciphertext []byte) (sharedKey []byte, err error) {
	k, ok := dk.backend.Decapsulate(ciphertext)
	if !ok {
		return nil, errCiphertext
	}
	return k, nil
}

// SharedSecret is Decapsulate under the name onecrypto.KeyAgreer gives it.
func (dk *DecapsulationKey) SharedSecret(ciphertext []byte) ([]byte, error) {
	return dk.Decapsulate(ciphertext)
}
