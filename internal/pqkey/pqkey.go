// Package pqkey lists the post-quantum public key algorithms as X.509 and
// PKCS #8 name them: ML-DSA (RFC 9881), ML-KEM (RFC 9935), SLH-DSA
// (RFC 9909), HSS, XMSS and XMSS^MT (RFC 9802) and the composites of
// draft-ietf-lamps-pq-composite-sigs-19 and -kem-24.
//
// For all of them the AlgorithmIdentifier has no parameters, the same object
// identifier names the key and, for signature keys, the signature, and the
// public key is the content of the BIT STRING as it is.
package pqkey

import (
	"crypto"
	stdmlkem "crypto/mlkem"
	"encoding/asn1"
	"errors"

	"recursiveai.org/go/onecrypto/composite"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/lms"
	"recursiveai.org/go/onecrypto/mldsa"
	"recursiveai.org/go/onecrypto/mlkem"
	"recursiveai.org/go/onecrypto/slhdsa"
	"recursiveai.org/go/onecrypto/xmss"
)

// The families, named as pkix.KeyType names them.
const (
	MLDSA          = "ml-dsa"
	MLKEM          = "ml-kem"
	SLHDSA         = "slh-dsa"
	CompositeMLDSA = "composite-ml-dsa"
	CompositeMLKEM = "composite-ml-kem"
	HSS            = "hss-lms"
	XMSS           = "xmss"
	XMSSMT         = "xmss-mt"
)

// Algorithm is one public key algorithm.
type Algorithm struct {
	OID    asn1.ObjectIdentifier
	Family string
	// Params is the *mldsa.Parameters, *mlkem.Parameters,
	// slhdsa.ParameterSet, composite.SignatureAlgorithm or
	// composite.KEMAlgorithm; nil for the hash-based keys, which state their
	// parameters themselves.
	Params any
	// Signs is set for signature keys.
	Signs bool
}

var all []*Algorithm

func add(family string, params any, signs bool, oid ...int) {
	all = append(all, &Algorithm{oid, family, params, signs})
}

func nist(group, arc int) []int { return []int{2, 16, 840, 1, 101, 3, 4, group, arc} }

func init() {
	for i, p := range []*mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		add(MLDSA, p, true, nist(3, 17+i)...)
	}
	for i, p := range []*mlkem.Parameters{mlkem.MLKEM512(), mlkem.MLKEM768(), mlkem.MLKEM1024()} {
		add(MLKEM, p, false, nist(4, 1+i)...)
	}
	// The order of the identifiers, id-slh-dsa-sha2-128s being 20.
	for i, p := range []slhdsa.ParameterSet{
		slhdsa.SHA2_128s, slhdsa.SHA2_128f, slhdsa.SHA2_192s, slhdsa.SHA2_192f, slhdsa.SHA2_256s, slhdsa.SHA2_256f,
		slhdsa.SHAKE_128s, slhdsa.SHAKE_128f, slhdsa.SHAKE_192s, slhdsa.SHAKE_192f, slhdsa.SHAKE_256s, slhdsa.SHAKE_256f,
	} {
		add(SLHDSA, p, true, nist(3, 20+i)...)
	}
	for _, a := range composite.SignatureAlgorithms() {
		add(CompositeMLDSA, a, true, a.OID()...)
	}
	for _, a := range composite.KEMAlgorithms() {
		add(CompositeMLKEM, a, false, a.OID()...)
	}
	add(HSS, nil, true, 1, 2, 840, 113549, 1, 9, 16, 3, 17)
	add(XMSS, nil, true, 1, 3, 6, 1, 5, 5, 7, 6, 34)
	add(XMSSMT, nil, true, 1, 3, 6, 1, 5, 5, 7, 6, 35)
}

// ByOID returns the algorithm of an object identifier, or nil.
func ByOID(oid asn1.ObjectIdentifier) *Algorithm {
	for _, a := range all {
		if a.OID.Equal(oid) {
			return a
		}
	}
	return nil
}

func byParams(family string, params any) *Algorithm {
	for _, a := range all {
		if a.Family == family && a.Params == params {
			return a
		}
	}
	return nil
}

var errKey = errs.New(errs.ErrFormat, "onecrypto: invalid public key")

// Public decodes a public key of the algorithm.
func (a *Algorithm) Public(encoded []byte) (crypto.PublicKey, error) {
	switch p := a.Params.(type) {
	case *mldsa.Parameters:
		return public(mldsa.NewPublicKey(p, encoded))
	case *mlkem.Parameters:
		return public(mlkem.NewEncapsulationKey(p, encoded))
	case slhdsa.ParameterSet:
		return public(slhdsa.NewPublicKey(p, encoded))
	case composite.SignatureAlgorithm:
		return public(composite.NewPublicKey(p, encoded))
	case composite.KEMAlgorithm:
		return public(composite.NewEncapsulationKey(p, encoded))
	}
	// The hash-based keys are checked by their verifiers, which tell a bad key
	// from a bad signature.
	var key crypto.PublicKey
	var err error
	b := append([]byte(nil), encoded...)
	switch a.Family {
	case HSS:
		key, err = lms.HSSPublicKey(b), lms.VerifyHSS(b, nil, nil)
	case XMSS:
		key, err = xmss.PublicKey(b), xmss.Verify(b, nil, nil)
	default:
		key, err = xmss.MTPublicKey(b), xmss.VerifyMT(b, nil, nil)
	}
	if errors.Is(err, errs.ErrFormat) {
		return nil, errKey
	}
	return key, nil
}

// public keeps a nil pointer of a failed constructor out of the interface.
func public[K crypto.PublicKey](k K, err error) (crypto.PublicKey, error) {
	if err != nil {
		return nil, err
	}
	return k, nil
}

// Encode returns the algorithm and the encoding of a public key. ok is false
// for a key of no algorithm here, a nil pointer and a hash-based key that is
// not well formed. An lms.PublicKey has no identifier of its own: X.509 holds
// HSS keys only.
func Encode(pub crypto.PublicKey) (a *Algorithm, encoded []byte, ok bool) {
	switch k := pub.(type) {
	case *mldsa.PublicKey:
		if k != nil {
			a, encoded = byParams(MLDSA, k.Parameters()), k.Bytes()
		}
	case *mlkem.EncapsulationKey:
		if k != nil {
			a, encoded = byParams(MLKEM, k.Parameters()), k.Bytes()
		}
	case *stdmlkem.EncapsulationKey768:
		if k != nil {
			a, encoded = byParams(MLKEM, mlkem.MLKEM768()), k.Bytes()
		}
	case *stdmlkem.EncapsulationKey1024:
		if k != nil {
			a, encoded = byParams(MLKEM, mlkem.MLKEM1024()), k.Bytes()
		}
	case *slhdsa.PublicKey:
		if k != nil {
			a, encoded = byParams(SLHDSA, k.ParameterSet()), k.Bytes()
		}
	case *composite.PublicKey:
		if k != nil {
			a, encoded = byParams(CompositeMLDSA, k.Algorithm()), k.Bytes()
		}
	case *composite.EncapsulationKey:
		if k != nil {
			a, encoded = byParams(CompositeMLKEM, k.Algorithm()), k.Bytes()
		}
	case lms.HSSPublicKey:
		a, encoded = hashBased(HSS, k)
	case xmss.PublicKey:
		a, encoded = hashBased(XMSS, k)
	case xmss.MTPublicKey:
		a, encoded = hashBased(XMSSMT, k)
	}
	return a, encoded, a != nil
}

func hashBased(family string, encoded []byte) (*Algorithm, []byte) {
	for _, a := range all {
		if a.Family == family {
			if _, err := a.Public(encoded); err == nil {
				return a, append([]byte(nil), encoded...)
			}
		}
	}
	return nil, nil
}
