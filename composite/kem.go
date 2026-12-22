package composite

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/asn1"
	"slices"

	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/mlkem"
	"recursiveai.org/go/onecrypto/x448"
)

// KEMAlgorithm is one of the composite ML-KEM algorithms of
// draft-ietf-lamps-pq-composite-kem-24 section 6.
type KEMAlgorithm uint8

// The composite KEM algorithms. All give a 32-byte shared key, combined with
// SHA3-256.
const (
	MLKEM768_RSA2048_SHA3_256 KEMAlgorithm = iota + 1
	MLKEM768_RSA3072_SHA3_256
	MLKEM768_RSA4096_SHA3_256
	MLKEM768_X25519_SHA3_256
	MLKEM768_ECDH_P256_SHA3_256
	MLKEM768_ECDH_P384_SHA3_256
	MLKEM768_ECDH_BrainpoolP256r1_SHA3_256
	MLKEM1024_RSA3072_SHA3_256
	MLKEM1024_ECDH_P384_SHA3_256
	MLKEM1024_ECDH_BrainpoolP384r1_SHA3_256
	MLKEM1024_X448_SHA3_256
	MLKEM1024_ECDH_P521_SHA3_256
)

type kemInfo struct {
	name, label string
	pq          func() *mlkem.Parameters
	trad        traditional
}

func oaep(bits int) traditional { return traditional{kind: rsaOAEP, bits: bits} }

func dh(c *curve) traditional { return traditional{kind: ecdhKEM, curve: c} }

// kems is indexed by KEMAlgorithm. The object identifiers are
// 1.3.6.1.5.5.7.6.55 onwards, in the same order.
var kems = [...]kemInfo{
	{},
	{"MLKEM768-RSA2048-SHA3-256", "MLKEM768-RSAOAEP2048", mlkem.MLKEM768, oaep(2048)},
	{"MLKEM768-RSA3072-SHA3-256", "MLKEM768-RSAOAEP3072", mlkem.MLKEM768, oaep(3072)},
	{"MLKEM768-RSA4096-SHA3-256", "MLKEM768-RSAOAEP4096", mlkem.MLKEM768, oaep(4096)},
	{"MLKEM768-X25519-SHA3-256", `\.//^\`, mlkem.MLKEM768, traditional{kind: montgomery25519}},
	{"MLKEM768-ECDH-P256-SHA3-256", "MLKEM768-P256", mlkem.MLKEM768, dh(p256)},
	{"MLKEM768-ECDH-P384-SHA3-256", "MLKEM768-P384", mlkem.MLKEM768, dh(p384)},
	{"MLKEM768-ECDH-brainpoolP256r1-SHA3-256", "MLKEM768-BP256", mlkem.MLKEM768, dh(bp256)},
	{"MLKEM1024-RSA3072-SHA3-256", "MLKEM1024-RSAOAEP3072", mlkem.MLKEM1024, oaep(3072)},
	{"MLKEM1024-ECDH-P384-SHA3-256", "MLKEM1024-P384", mlkem.MLKEM1024, dh(p384)},
	{"MLKEM1024-ECDH-brainpoolP384r1-SHA3-256", "MLKEM1024-BP384", mlkem.MLKEM1024, dh(bp384)},
	{"MLKEM1024-X448-SHA3-256", "MLKEM1024-X448", mlkem.MLKEM1024, traditional{kind: montgomery448}},
	{"MLKEM1024-ECDH-P521-SHA3-256", "MLKEM1024-P521", mlkem.MLKEM1024, dh(p521)},
}

// KEMAlgorithms returns every composite KEM algorithm.
func KEMAlgorithms() []KEMAlgorithm {
	out := make([]KEMAlgorithm, len(kems)-1)
	for i := range out {
		out[i] = KEMAlgorithm(i + 1)
	}
	return out
}

func (a KEMAlgorithm) info() (*kemInfo, error) {
	if a == 0 || int(a) >= len(kems) {
		return nil, errAlgorithm
	}
	return &kems[a], nil
}

// String returns the name the draft gives the algorithm, without "id-", or ""
// for a value that is not one of the constants.
func (a KEMAlgorithm) String() string {
	i, err := a.info()
	if err != nil {
		return ""
	}
	return i.name
}

// OID returns the object identifier of the algorithm, or nil for a value that
// is not one of the constants.
func (a KEMAlgorithm) OID() asn1.ObjectIdentifier {
	if _, err := a.info(); err != nil {
		return nil
	}
	return asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 54 + int(a)}
}

// EncapsulationKey is a composite ML-KEM public key.
type EncapsulationKey struct {
	alg  KEMAlgorithm
	pq   *mlkem.EncapsulationKey
	trad crypto.PublicKey
	enc  []byte
}

// NewEncapsulationKey decodes a public key: the ML-KEM key followed by the
// traditional one (section 4.1).
func NewEncapsulationKey(alg KEMAlgorithm, encoded []byte) (*EncapsulationKey, error) {
	i, err := alg.info()
	if err != nil {
		return nil, err
	}
	n := i.pq().EncapsulationKeySize()
	if len(encoded) <= n || len(encoded) > n+1024 {
		return nil, errPublicKey
	}
	pq, err := mlkem.NewEncapsulationKey(i.pq(), encoded[:n])
	if err != nil {
		return nil, errPublicKey
	}
	trad, err := i.trad.parsePublic(encoded[n:])
	if err != nil {
		return nil, err
	}
	return &EncapsulationKey{alg, pq, trad, bytes.Clone(encoded)}, nil
}

// Algorithm returns the algorithm of the key.
func (ek *EncapsulationKey) Algorithm() KEMAlgorithm { return ek.alg }

// Bytes returns the encoding of the key.
func (ek *EncapsulationKey) Bytes() []byte { return bytes.Clone(ek.enc) }

// Equal reports whether ek and x are the same key.
func (ek *EncapsulationKey) Equal(x crypto.PublicKey) bool {
	o, ok := x.(*EncapsulationKey)
	return ok && o != nil && ek.alg == o.alg && bytes.Equal(ek.enc, o.enc)
}

// combine is the KEM combiner of section 3.4:
// SHA3-256(mlkemSS || tradSS || tradCT || tradPK || Label).
func combine(label string, pqShared, tradShared, tradCiphertext, tradPublic []byte) []byte {
	h := sha3.New256()
	h.Write(pqShared)
	h.Write(tradShared)
	h.Write(tradCiphertext)
	h.Write(tradPublic)
	h.Write([]byte(label))
	return h.Sum(nil)
}

// Encapsulate makes a shared key and the ciphertext that carries it to the
// holder of the private key, with randomness from crypto/rand. The ciphertext
// is not authenticated: it says nothing about who made it.
func (ek *EncapsulationKey) Encapsulate() (sharedKey, ciphertext []byte, err error) {
	i, err := ek.alg.info()
	if err != nil {
		return nil, nil, err
	}
	pqShared, pqCiphertext := ek.pq.Encapsulate()
	defer clear(pqShared)
	tradShared, tradCiphertext, err := encapsulate(ek.trad)
	if err != nil {
		return nil, nil, err
	}
	defer clear(tradShared)
	tradPublic := ek.enc[i.pq().EncapsulationKeySize():]
	sharedKey = combine(i.label, pqShared, tradShared, tradCiphertext, tradPublic)
	return sharedKey, slices.Concat(pqCiphertext, tradCiphertext), nil
}

// encapsulate turns RSA-OAEP or Diffie-Hellman into a KEM (sections 2.1, 2.2).
func encapsulate(public crypto.PublicKey) (shared, ciphertext []byte, err error) {
	failed := func(err error) error {
		return errs.Wrap(errs.ErrFormat, "composite: encapsulation failed", err)
	}
	switch k := public.(type) {
	case *rsa.PublicKey:
		shared = make([]byte, 32)
		rand.Read(shared)
		ciphertext, err = rsa.EncryptOAEP(sha256.New(), rand.Reader, k, shared, nil)
		if err != nil {
			return nil, nil, failed(err)
		}
		return shared, ciphertext, nil
	case *ecdh.PublicKey:
		e, err := k.Curve().GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, failed(err)
		}
		if shared, err = e.ECDH(k); err != nil {
			return nil, nil, failed(err)
		}
		return shared, e.PublicKey().Bytes(), nil
	case *brainpool.PublicKey:
		e, err := brainpool.GenerateKey(k.Curve(), rand.Reader)
		if err != nil {
			return nil, nil, failed(err)
		}
		if shared, err = e.ECDH(k); err != nil {
			return nil, nil, failed(err)
		}
		return shared, e.PublicKey().Bytes(), nil
	case *x448.PublicKey:
		e, err := x448.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, failed(err)
		}
		if shared, err = e.ECDH(k); err != nil {
			return nil, nil, failed(err)
		}
		return shared, e.PublicKey().Bytes(), nil
	}
	return nil, nil, errPublicKey
}

// DecapsulationKey is a composite ML-KEM private key. It is safe for concurrent
// use and has the method set of onecrypto.KeyAgreer.
type DecapsulationKey struct {
	ek   *EncapsulationKey
	pq   *mlkem.DecapsulationKey
	trad any
	enc  []byte
}

// String does not show the key, so that printing or logging does not leak it.
func (DecapsulationKey) String() string { return "composite ML-KEM decapsulation key" }

// GoString does the same for %#v.
func (v DecapsulationKey) GoString() string { return v.String() }

// NewDecapsulationKey decodes a private key: the 64-byte ML-KEM seed followed
// by the traditional private key (section 4.2).
func NewDecapsulationKey(alg KEMAlgorithm, encoded []byte) (*DecapsulationKey, error) {
	i, err := alg.info()
	if err != nil {
		return nil, err
	}
	if len(encoded) <= mlkem.SeedSize || len(encoded) > maxPrivateKeySize {
		return nil, errPrivateKey
	}
	pq, err := mlkem.NewDecapsulationKey(i.pq(), encoded[:mlkem.SeedSize])
	if err != nil {
		return nil, errPrivateKey
	}
	trad, public, err := i.trad.parsePrivate(encoded[mlkem.SeedSize:])
	if err != nil {
		return nil, err
	}
	ek, err := NewEncapsulationKey(alg, append(pq.EncapsulationKey().Bytes(), public...))
	if err != nil {
		return nil, errPrivateKey
	}
	return &DecapsulationKey{ek, pq, trad, bytes.Clone(encoded)}, nil
}

// GenerateDecapsulationKey makes a new key from crypto/rand.
func GenerateDecapsulationKey(alg KEMAlgorithm) (*DecapsulationKey, error) {
	i, err := alg.info()
	if err != nil {
		return nil, err
	}
	seed := make([]byte, mlkem.SeedSize)
	rand.Read(seed)
	trad, err := i.trad.generate()
	if err != nil {
		return nil, err
	}
	enc := append(seed, trad...)
	defer clear(enc)
	defer clear(trad)
	return NewDecapsulationKey(alg, enc)
}

// Algorithm returns the algorithm of the key.
func (dk *DecapsulationKey) Algorithm() KEMAlgorithm { return dk.ek.alg }

// Bytes returns the encoding of the key. It is secret.
func (dk *DecapsulationKey) Bytes() []byte { return bytes.Clone(dk.enc) }

// EncapsulationKey returns the public key.
func (dk *DecapsulationKey) EncapsulationKey() *EncapsulationKey { return dk.ek }

// Public returns the public key, an [*EncapsulationKey].
func (dk *DecapsulationKey) Public() crypto.PublicKey { return dk.ek }

// Equal reports whether dk and x are the same key, comparing in constant time.
func (dk *DecapsulationKey) Equal(x crypto.PrivateKey) bool {
	o, ok := x.(*DecapsulationKey)
	return ok && o != nil && dk.ek.alg == o.ek.alg && subtle.ConstantTimeCompare(dk.enc, o.enc) == 1
}

var errDecapsulate = errs.New(errs.ErrFormat, "composite: decapsulation failed")

// Decapsulate returns the shared key of a ciphertext. Every ciphertext it
// refuses, for its length or because either component rejects it, gives the
// same error, which matches onecrypto.ErrFormat.
//
// A changed ciphertext need not be refused: ML-KEM and Diffie-Hellman then give
// an unrelated shared key, so whatever uses the key has to authenticate.
func (dk *DecapsulationKey) Decapsulate(ciphertext []byte) (sharedKey []byte, err error) {
	i, err := dk.ek.alg.info()
	if err != nil {
		return nil, err
	}
	n := i.pq().CiphertextSize()
	if len(ciphertext) <= n || len(ciphertext) > n+1024 {
		return nil, errDecapsulate
	}
	// ML-KEM rejects implicitly, so only the other half can fail here.
	pqShared, err := dk.pq.Decapsulate(ciphertext[:n])
	if err != nil {
		return nil, errDecapsulate
	}
	defer clear(pqShared)
	tradCiphertext := ciphertext[n:]
	tradShared, ok := decapsulate(dk.trad, tradCiphertext)
	if !ok {
		return nil, errDecapsulate
	}
	defer clear(tradShared)
	return combine(i.label, pqShared, tradShared, tradCiphertext, dk.ek.enc[i.pq().EncapsulationKeySize():]), nil
}

// SharedSecret is Decapsulate under the name onecrypto.KeyAgreer gives it.
func (dk *DecapsulationKey) SharedSecret(ciphertext []byte) ([]byte, error) {
	return dk.Decapsulate(ciphertext)
}

func decapsulate(private any, ciphertext []byte) (shared []byte, ok bool) {
	var err error
	switch k := private.(type) {
	case *rsa.PrivateKey:
		// The ciphertext has the length of the modulus (section 3.3), and the
		// secret in it 32 bytes (section 6.1).
		if len(ciphertext) != k.Size() {
			return nil, false
		}
		shared, err = rsa.DecryptOAEP(sha256.New(), nil, k, ciphertext, nil)
		return shared, err == nil && len(shared) == 32
	case *ecdh.PrivateKey:
		p, err := k.Curve().NewPublicKey(ciphertext)
		// Only uncompressed points have this length.
		if err != nil || len(ciphertext) != len(k.PublicKey().Bytes()) {
			return nil, false
		}
		shared, err = k.ECDH(p) // refuses the all-zero result of X25519
		return shared, err == nil
	case *brainpool.PrivateKey:
		p, err := brainpool.NewPublicKey(k.Curve(), ciphertext)
		if err != nil || len(ciphertext) != len(k.PublicKey().Bytes()) {
			return nil, false
		}
		shared, err = k.ECDH(p)
		return shared, err == nil
	case *x448.PrivateKey:
		p, err := x448.NewPublicKey(ciphertext)
		if err != nil {
			return nil, false
		}
		shared, err = k.ECDH(p)
		return shared, err == nil
	}
	return nil, false
}
