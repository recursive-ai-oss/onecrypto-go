package policy

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"time"

	"recursiveai.org/go/onecrypto/composite"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/mldsa"
	ourmlkem "recursiveai.org/go/onecrypto/mlkem"
)

// The default post-quantum hybrids, under the names of their drafts.
const (
	compositeSignature Algorithm = "MLDSA65-Ed25519-SHA512"
	compositeKEM       Algorithm = "MLKEM768-X25519-SHA3-256"
)

func (p *Policy) newKey(alg Algorithm, use Use) error {
	return p.Check(alg, use, time.Time{}).Err()
}

// NewSigningKey generates a signing key of the kind NewSignature names: an
// ed25519.PrivateKey, a *mldsa.PrivateKey or a *composite.PrivateKey. It fails
// when the policy rejects that algorithm for new signatures, and for any other
// name.
func (p *Policy) NewSigningKey() (crypto.Signer, error) {
	if p == nil {
		p = standard
	}
	alg := p.NewSignature
	if err := p.newKey(alg, UseSign); err != nil {
		return nil, err
	}
	switch alg {
	case Ed25519:
		_, k, err := ed25519.GenerateKey(rand.Reader)
		return k, err
	case MLDSA44:
		return mldsa.GenerateKey(mldsa.MLDSA44())
	case MLDSA65:
		return mldsa.GenerateKey(mldsa.MLDSA65())
	case MLDSA87:
		return mldsa.GenerateKey(mldsa.MLDSA87())
	}
	for _, a := range composite.SignatureAlgorithms() {
		if Algorithm(a.String()) == alg {
			return composite.GenerateKey(a)
		}
	}
	return nil, errs.New(errs.ErrUnsupported, "policy: cannot generate a signing key for "+string(alg))
}

// NewDecryptionKey generates a decryption key of the kind NewKEM names: an
// *ecdh.PrivateKey, a *mlkem.DecapsulationKey768 or 1024 of the standard
// library, a *mlkem.DecapsulationKey of this module for ML-KEM-512, or a
// *composite.DecapsulationKey. It fails when the policy rejects
// that algorithm for new data, and for any other name.
func (p *Policy) NewDecryptionKey() (crypto.PrivateKey, error) {
	if p == nil {
		p = standard
	}
	alg := p.NewKEM
	if err := p.newKey(alg, UseEncrypt); err != nil {
		return nil, err
	}
	switch alg {
	case X25519:
		return ecdh.X25519().GenerateKey(rand.Reader)
	case MLKEM512:
		return ourmlkem.GenerateKey(ourmlkem.MLKEM512())
	case MLKEM768:
		return mlkem.GenerateKey768()
	case MLKEM1024:
		return mlkem.GenerateKey1024()
	}
	for _, a := range composite.KEMAlgorithms() {
		if Algorithm(a.String()) == alg {
			return composite.GenerateDecapsulationKey(a)
		}
	}
	return nil, errs.New(errs.ErrUnsupported, "policy: cannot generate a decryption key for "+string(alg))
}
