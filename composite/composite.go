// Package composite implements composite ML-DSA signatures and composite
// ML-KEM: a post-quantum algorithm and a traditional one used as one key. A
// signature is valid only if both halves are, and a shared key depends on both
// key establishments.
//
// It follows draft-ietf-lamps-pq-composite-sigs-19 and
// draft-ietf-lamps-pq-composite-kem-24. These are Internet-Drafts: identifiers,
// labels and encodings may change before they become RFCs, and data made with
// this package may then stop being readable by others.
//
// The components come from the standard library (RSA, ECDSA and ECDH on the
// NIST curves, Ed25519, X25519, ML-KEM through [recursiveai.org/go/onecrypto/mlkem])
// and from this module (ML-DSA, Ed448, X448 and Brainpool), and are as
// resistant to side channels as those are. The draft does not allow a
// component key to be used on its own as well; this package offers no way to
// take one out.
package composite

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"math/big"

	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/ed448"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/x448"
)

var (
	errAlgorithm  = errs.New(errs.ErrUnsupported, "composite: unknown algorithm")
	errPublicKey  = errs.New(errs.ErrFormat, "composite: invalid public key")
	errPrivateKey = errs.New(errs.ErrFormat, "composite: invalid private key")
)

// maxPrivateKeySize is well above the largest private key, one with RSA-4096.
const maxPrivateKeySize = 4096

type kind uint8

const (
	rsaPSS kind = iota + 1
	rsaPKCS1
	rsaOAEP
	ecdsaSig
	ecdhKEM
	edwards25519
	edwards448
	montgomery25519
	montgomery448
)

// curve is a named elliptic curve of the NIST or the Brainpool family.
type curve struct {
	oid       asn1.ObjectIdentifier
	size      int
	nist      ecdh.Curve
	nistEC    elliptic.Curve
	brainpool *brainpool.Curve
}

var (
	p256  = &curve{asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}, 32, ecdh.P256(), elliptic.P256(), nil}
	p384  = &curve{asn1.ObjectIdentifier{1, 3, 132, 0, 34}, 48, ecdh.P384(), elliptic.P384(), nil}
	p521  = &curve{asn1.ObjectIdentifier{1, 3, 132, 0, 35}, 66, ecdh.P521(), elliptic.P521(), nil}
	bp256 = &curve{brainpool.P256r1().OID(), 32, nil, nil, brainpool.P256r1()}
	bp384 = &curve{brainpool.P384r1().OID(), 48, nil, nil, brainpool.P384r1()}
)

// traditional describes the component that is not post-quantum.
type traditional struct {
	kind  kind
	bits  int         // RSA modulus
	curve *curve      // ECDSA and ECDH
	hash  crypto.Hash // RSA and ECDSA signatures
}

// rawSize is the size of a private key that is a plain octet string.
func (t traditional) rawSize() int {
	switch t.kind {
	case edwards25519, montgomery25519:
		return 32
	case edwards448:
		return ed448.SeedSize
	case montgomery448:
		return 56
	}
	return 0
}

func (t traditional) isRSA() bool {
	return t.kind == rsaPSS || t.kind == rsaPKCS1 || t.kind == rsaOAEP
}

// parsePublic reads the traditional half of a public key: an RSAPublicKey, an
// uncompressed point or the octets of RFC 8032 and RFC 7748 (section 4 of both
// drafts). Each key has one accepted encoding.
func (t traditional) parsePublic(data []byte) (crypto.PublicKey, error) {
	switch {
	case t.isRSA():
		k, err := x509.ParsePKCS1PublicKey(data)
		if err != nil || k.N.BitLen() != t.bits || !bytes.Equal(x509.MarshalPKCS1PublicKey(k), data) {
			return nil, errPublicKey
		}
		return k, nil
	case t.curve != nil:
		c := t.curve
		if len(data) != 1+2*c.size || data[0] != 4 {
			return nil, errPublicKey
		}
		if c.brainpool != nil {
			k, err := brainpool.NewPublicKey(c.brainpool, data)
			if err != nil {
				return nil, errPublicKey
			}
			return k, nil
		}
		k, err := c.nist.NewPublicKey(data) // checks that the point is on the curve
		if err != nil {
			return nil, errPublicKey
		}
		if t.kind == ecdhKEM {
			return k, nil
		}
		return &ecdsa.PublicKey{
			Curve: c.nistEC,
			X:     new(big.Int).SetBytes(data[1 : 1+c.size]),
			Y:     new(big.Int).SetBytes(data[1+c.size:]),
		}, nil
	case t.kind == edwards25519:
		if len(data) != ed25519.PublicKeySize {
			return nil, errPublicKey
		}
		return ed25519.PublicKey(bytes.Clone(data)), nil
	case t.kind == edwards448:
		if len(data) != ed448.PublicKeySize {
			return nil, errPublicKey
		}
		return ed448.PublicKey(bytes.Clone(data)), nil
	case t.kind == montgomery25519:
		k, err := ecdh.X25519().NewPublicKey(data)
		if err != nil {
			return nil, errPublicKey
		}
		return k, nil
	}
	k, err := x448.NewPublicKey(data)
	if err != nil {
		return nil, errPublicKey
	}
	return k, nil
}

// ecPrivateKey is the one encoding of an EC private key the drafts allow: an
// ECPrivateKey (RFC 5915) that names its curve and has no public key.
func (c *curve) ecPrivateKey(d []byte) []byte {
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.Int64(1)
		b.OctetString(d)
		b.Explicit(0, func(b *der.Builder) { b.OID(c.oid) })
	})
	out, _ := b.Bytes() // cannot fail for these values
	return out
}

// parsePrivate reads the traditional half of a private key and returns the key
// with the encoding of its public half.
func (t traditional) parsePrivate(data []byte) (key any, public []byte, err error) {
	switch {
	case t.isRSA():
		k, err := x509.ParsePKCS1PrivateKey(data)
		if err != nil || len(k.Primes) != 2 || k.N.BitLen() != t.bits {
			return nil, nil, errPrivateKey
		}
		return k, x509.MarshalPKCS1PublicKey(&k.PublicKey), nil
	case t.curve != nil:
		c := t.curve
		// The scalar follows the SEQUENCE header, the version and the
		// OCTET STRING header, seven octets on these curves. Everything
		// around it is public and fixed.
		const before = 7
		if len(data) < before+c.size || !bytes.Equal(c.ecPrivateKey(data[before:before+c.size]), data) {
			return nil, nil, errPrivateKey
		}
		d := data[before : before+c.size]
		if c.brainpool != nil {
			k, err := brainpool.NewPrivateKey(c.brainpool, d)
			if err != nil {
				return nil, nil, errPrivateKey
			}
			return k, k.PublicKey().Bytes(), nil
		}
		e, err := c.nist.NewPrivateKey(d)
		if err != nil {
			return nil, nil, errPrivateKey
		}
		if t.kind == ecdhKEM {
			return e, e.PublicKey().Bytes(), nil
		}
		k, err := x509.ParseECPrivateKey(data)
		if err != nil {
			return nil, nil, errPrivateKey
		}
		return k, e.PublicKey().Bytes(), nil
	}
	if len(data) != t.rawSize() {
		return nil, nil, errPrivateKey
	}
	switch t.kind {
	case edwards25519:
		k := ed25519.NewKeyFromSeed(data)
		return k, k[ed25519.SeedSize:], nil
	case edwards448:
		k := ed448.NewKeyFromSeed(data)
		return k, k.Public().(ed448.PublicKey), nil
	case montgomery25519:
		k, err := ecdh.X25519().NewPrivateKey(data)
		if err != nil {
			return nil, nil, errPrivateKey
		}
		return k, k.PublicKey().Bytes(), nil
	}
	k, err := x448.NewPrivateKey(data)
	if err != nil {
		return nil, nil, errPrivateKey
	}
	return k, k.PublicKey().Bytes(), nil
}

// generate makes a new traditional private key and returns its encoding.
func (t traditional) generate() ([]byte, error) {
	switch {
	case t.isRSA():
		k, err := rsa.GenerateKey(rand.Reader, t.bits)
		if err != nil {
			return nil, errs.Wrap(errs.ErrPolicy, "composite: RSA key generation failed", err)
		}
		return x509.MarshalPKCS1PrivateKey(k), nil
	case t.curve != nil:
		if c := t.curve.brainpool; c != nil {
			k, err := brainpool.GenerateKey(c, rand.Reader)
			if err != nil {
				return nil, err
			}
			return t.curve.ecPrivateKey(k.Bytes()), nil
		}
		k, err := t.curve.nist.GenerateKey(rand.Reader)
		if err != nil {
			return nil, errs.Wrap(errs.ErrPolicy, "composite: EC key generation failed", err)
		}
		return t.curve.ecPrivateKey(k.Bytes()), nil
	}
	// Any string of the right length is an Edwards or Montgomery private key.
	out := make([]byte, t.rawSize())
	rand.Read(out)
	return out, nil
}
