// Package keyapi is how the format packages use private keys without importing
// the root package.
package keyapi

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/mlkem"

	"recursiveai.org/go/onecrypto/internal/errs"
)

// KeyAgreer has the method set of onecrypto.KeyAgreer, which documents it.
type KeyAgreer interface {
	Public() crypto.PublicKey
	SharedSecret(fromSender []byte) ([]byte, error)
}

// SharedPoint returns the whole shared point of a Brainpool key and another
// party's point, both uncompressed, for the one format that hashes more than
// its x-coordinate. Package brainpool sets it; a key of another kind is
// refused.
var SharedPoint func(priv KeyAgreer, point []byte) ([]byte, error)

// Agreer returns priv as a KeyAgreer: priv itself, or an adapter for the
// standard library's ECDH and ML-KEM key types.
func Agreer(priv crypto.PrivateKey) (KeyAgreer, error) {
	switch k := priv.(type) {
	case KeyAgreer:
		return k, nil
	case *ecdh.PrivateKey:
		return ecdhKey{k}, nil
	case *ecdsa.PrivateKey:
		e, err := k.ECDH()
		if err != nil {
			return nil, errs.Wrap(errs.ErrUnsupported, "onecrypto: EC key cannot be used for ECDH", err)
		}
		return ecdhKey{e}, nil
	case *mlkem.DecapsulationKey768:
		return kem{k.EncapsulationKey(), k.Decapsulate}, nil
	case *mlkem.DecapsulationKey1024:
		return kem{k.EncapsulationKey(), k.Decapsulate}, nil
	}
	return nil, errs.New(errs.ErrUnsupported, "onecrypto: key type cannot agree on a key")
}

type ecdhKey struct{ k *ecdh.PrivateKey }

func (e ecdhKey) Public() crypto.PublicKey { return e.k.PublicKey() }

func (e ecdhKey) SharedSecret(point []byte) ([]byte, error) {
	pub, err := e.k.Curve().NewPublicKey(point)
	if err != nil {
		return nil, errs.Wrap(errs.ErrFormat, "onecrypto: invalid ECDH public key", err)
	}
	s, err := e.k.ECDH(pub)
	if err != nil {
		return nil, errs.Wrap(errs.ErrFormat, "onecrypto: ECDH failed", err)
	}
	return s, nil
}

type kem struct {
	pub         crypto.PublicKey
	decapsulate func([]byte) ([]byte, error)
}

func (k kem) Public() crypto.PublicKey { return k.pub }

// SharedSecret fails only for a ciphertext of the wrong length: ML-KEM rejects
// any other invalid one implicitly.
func (k kem) SharedSecret(ciphertext []byte) ([]byte, error) {
	s, err := k.decapsulate(ciphertext)
	if err != nil {
		return nil, errs.Wrap(errs.ErrFormat, "onecrypto: invalid KEM ciphertext", err)
	}
	return s, nil
}
