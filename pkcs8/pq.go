package pkcs8

import (
	"crypto"
	stdmlkem "crypto/mlkem"
	"encoding/asn1"

	"recursiveai.org/go/onecrypto/composite"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/pqkey"
	"recursiveai.org/go/onecrypto/mldsa"
	"recursiveai.org/go/onecrypto/mlkem"
	"recursiveai.org/go/onecrypto/slhdsa"
)

// Form chooses which of the forms of RFC 9881 6 and RFC 9935 6 an ML-DSA or
// ML-KEM private key is written in.
type Form int

const (
	// FormDefault writes the seed, or the expanded key of a key that has no
	// seed. It is the only form of every other algorithm.
	FormDefault Form = iota
	// FormSeed writes the seed alone, the form the RFCs recommend.
	FormSeed
	// FormExpanded writes the expanded key alone.
	FormExpanded
	// FormBoth writes the seed and the expanded key.
	FormBoth
)

// MarshalForm is [Marshal] with a choice of form. It returns an error matching
// onecrypto.ErrUnsupported for a form the key cannot be written in: a key
// imported expanded has no seed, and other algorithms have one form only.
func MarshalForm(key crypto.PrivateKey, form Form) ([]byte, error) {
	if form == FormDefault {
		return Marshal(key)
	}
	alg, private, err := marshalPostQuantum(key, form)
	if err != nil {
		return nil, err
	}
	k, err := build(alg, nil, private)
	if err != nil {
		return nil, err
	}
	return k.Raw, nil
}

// postQuantum decodes the privateKey field of a post-quantum key.
func (k *PrivateKeyInfo) postQuantum(a *pqkey.Algorithm) (crypto.PrivateKey, error) {
	if k.Algorithm.Parameters != nil {
		return nil, malformed("key parameters")
	}
	switch p := a.Params.(type) {
	case *mldsa.Parameters:
		seed, expanded, err := seedOrExpanded(k.PrivateKey)
		if err != nil {
			return nil, err
		}
		switch {
		case seed == nil:
			return private(mldsa.NewPrivateKeyFromExpanded(p, expanded))
		case expanded == nil:
			return private(mldsa.NewPrivateKey(p, seed))
		}
		return private(mldsa.NewPrivateKeyFromBoth(p, seed, expanded))
	case *mlkem.Parameters:
		seed, expanded, err := seedOrExpanded(k.PrivateKey)
		if err != nil {
			return nil, err
		}
		switch {
		case seed == nil:
			return private(mlkem.NewDecapsulationKeyFromExpanded(p, expanded))
		case expanded == nil:
			return private(mlkem.NewDecapsulationKey(p, seed))
		}
		return private(mlkem.NewDecapsulationKeyFromBoth(p, seed, expanded))
	case slhdsa.ParameterSet:
		// RFC 9909 7: the octets of FIPS 205, without a wrapping.
		return private(slhdsa.ParsePrivateKey(p, k.PrivateKey))
	case composite.SignatureAlgorithm:
		return private(composite.NewPrivateKey(p, k.PrivateKey))
	case composite.KEMAlgorithm:
		return private(composite.NewDecapsulationKey(p, k.PrivateKey))
	}
	return nil, unusable("stateful hash-based private key, which needs a state store")
}

// private keeps a nil pointer of a failed constructor out of the interface.
func private[K crypto.PrivateKey](k K, err error) (crypto.PrivateKey, error) {
	if err != nil {
		return nil, err
	}
	return k, nil
}

// maxMLKeySize is above the largest ML-DSA and ML-KEM choice, the seed and
// expanded key of ML-DSA-87.
const maxMLKeySize = 8 << 10

// seedOrExpanded reads the CHOICE of RFC 9881 6 and RFC 9935 6: a seed [0],
// an expandedKey OCTET STRING, or a SEQUENCE of both. The tag says which.
// What is absent is nil.
func seedOrExpanded(data []byte) (seed, expanded []byte, err error) {
	bad := malformed("private key")
	if len(data) > maxMLKeySize {
		return nil, nil, bad
	}
	e, err := der.Options{DER: true}.Decode(data)
	if err != nil {
		return nil, nil, bad
	}
	octets := func(e der.Element) []byte {
		if !e.IsUniversal(der.TagOctetString) || e.Constructed || len(e.Content) == 0 {
			return nil
		}
		return e.Content
	}
	switch {
	case e.IsContext(0) && !e.Constructed && len(e.Content) != 0:
		return e.Content, nil, nil
	case e.IsUniversal(der.TagOctetString):
		if expanded = octets(e); expanded != nil {
			return nil, expanded, nil
		}
	case e.IsUniversal(der.TagSequence):
		f, err := e.Children()
		if err == nil && len(f) == 2 {
			if seed, expanded = octets(f[0]), octets(f[1]); seed != nil && expanded != nil {
				return seed, expanded, nil
			}
		}
	}
	return nil, nil, bad
}

// marshalPostQuantum returns the identifier and the privateKey content of a
// post-quantum key.
func marshalPostQuantum(key crypto.PrivateKey, form Form) (asn1.ObjectIdentifier, []byte, error) {
	var (
		public         crypto.PublicKey
		seed, expanded []byte // ML-DSA and ML-KEM
		plain          []byte // the others
	)
	switch k := key.(type) {
	case *mldsa.PrivateKey:
		if k != nil {
			public, seed, expanded = k.Public(), k.Seed(), k.Expanded()
		}
	case *mlkem.DecapsulationKey:
		if k != nil {
			public, seed, expanded = k.Public(), k.Seed(), k.Expanded()
		}
	case *stdmlkem.DecapsulationKey768:
		if k != nil {
			public, seed = k.EncapsulationKey(), k.Bytes()
		}
	case *stdmlkem.DecapsulationKey1024:
		if k != nil {
			public, seed = k.EncapsulationKey(), k.Bytes()
		}
	case *slhdsa.PrivateKey:
		if k != nil {
			public, plain = k.PublicKey(), k.Bytes()
		}
	case *composite.PrivateKey:
		if k != nil {
			public, plain = k.Public(), k.Bytes()
		}
	case *composite.DecapsulationKey:
		if k != nil {
			public, plain = k.Public(), k.Bytes()
		}
	}
	a, _, ok := pqkey.Encode(public)
	if !ok {
		return nil, nil, unusable("private key type")
	}
	noForm := errs.New(errs.ErrUnsupported, "pkcs8: the key cannot be written in that form")
	if plain != nil {
		if form != FormDefault {
			return nil, nil, noForm
		}
		return a.OID, plain, nil
	}
	if form == FormDefault {
		form = FormSeed
		if seed == nil {
			form = FormExpanded
		}
	}
	// A key of crypto/mlkem gives its seed only.
	if seed == nil && form != FormExpanded || expanded == nil && form != FormSeed {
		return nil, nil, noForm
	}
	var b der.Builder
	switch form {
	case FormSeed:
		b.Primitive(der.ClassContext, 0, seed)
	case FormExpanded:
		b.OctetString(expanded)
	case FormBoth:
		b.Sequence(func(b *der.Builder) {
			b.OctetString(seed)
			b.OctetString(expanded)
		})
	default:
		return nil, nil, noForm
	}
	out, err := b.Bytes()
	if err != nil {
		return nil, nil, malformed("private key")
	}
	return a.OID, out, nil
}
