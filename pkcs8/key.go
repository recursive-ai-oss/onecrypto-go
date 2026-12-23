package pkcs8

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"

	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/ed448"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/pqkey"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/x448"
)

// The key algorithms. A new one is added here, to [PrivateKeyInfo.Key], to
// [Marshal] and to [MarshalPublicKey].
var (
	oidRSA     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidRSAOAEP = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 7}
	oidRSAPSS  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidDSA     = asn1.ObjectIdentifier{1, 2, 840, 10040, 4, 1}
	oidEC      = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidX25519  = asn1.ObjectIdentifier{1, 3, 101, 110}
	oidX448    = asn1.ObjectIdentifier{1, 3, 101, 111}
	oidEd25519 = asn1.ObjectIdentifier{1, 3, 101, 112}
	oidEd448   = asn1.ObjectIdentifier{1, 3, 101, 113}
)

var null = []byte{5, 0}

// maxRSAKeySize bounds the encoding of an RSA private key, which is checked
// with arithmetic that grows faster than its size. A 16384-bit key takes less
// than 10 KiB.
const maxRSAKeySize = 16 << 10

func isRSA(oid asn1.ObjectIdentifier) bool {
	return oid.Equal(oidRSA) || oid.Equal(oidRSAPSS) || oid.Equal(oidRSAOAEP)
}

func unusable(what string) error {
	return errs.New(errs.ErrUnsupported, "pkcs8: unsupported "+what)
}

func brainpoolCurve(oid asn1.ObjectIdentifier) *brainpool.Curve {
	for _, c := range []*brainpool.Curve{brainpool.P256r1(), brainpool.P384r1(), brainpool.P512r1()} {
		if oid.Equal(c.OID()) {
			return c
		}
	}
	return nil
}

// namedCurve reads ECParameters, of which only namedCurve is allowed
// (RFC 5480 2.1.1).
func namedCurve(params []byte) (asn1.ObjectIdentifier, error) {
	e, err := der.Options{DER: true}.Decode(params)
	if err != nil || !e.IsUniversal(der.TagOID) {
		return nil, unusable("elliptic curve parameters")
	}
	oid, err := e.OID()
	if err != nil {
		return nil, malformed("curve")
	}
	return oid, nil
}

// ecPrivateKey is the ECPrivateKey of SEC 1 C.4 and RFC 5915.
type ecPrivateKey struct {
	d []byte
	// params and public are the complete [0] and [1] elements, or nil.
	params, public []byte
	curve          asn1.ObjectIdentifier
}

func (o options) parseEC(data []byte) (ecPrivateKey, error) {
	var k ecPrivateKey
	bad := malformed("EC private key")
	e, err := o.decode(data)
	if err != nil {
		return k, err
	}
	f, err := sequence(e)
	if err != nil || len(f) < 2 || len(f) > 4 || !f[0].IsUniversal(der.TagInteger) || !f[1].IsUniversal(der.TagOctetString) {
		return k, bad
	}
	if v, err := f[0].Int64(); err != nil || v != 1 {
		return k, bad
	}
	if k.d, err = f[1].OctetString(); err != nil || len(k.d) == 0 || len(k.d) > 66 {
		return k, bad
	}
	rest := f[2:]
	if len(rest) > 0 && rest[0].IsContext(0) {
		x, err := rest[0].Explicit()
		if err != nil || !x.IsUniversal(der.TagOID) {
			return k, unusable("elliptic curve parameters")
		}
		if k.curve, err = x.OID(); err != nil {
			return k, bad
		}
		k.params, rest = rest[0].Raw, rest[1:]
	}
	if len(rest) > 0 && rest[0].IsContext(1) {
		k.public, rest = rest[0].Raw, rest[1:]
	}
	if len(rest) != 0 {
		return k, bad
	}
	return k, nil
}

// Key returns the key as *rsa.PrivateKey, *ecdsa.PrivateKey,
// ed25519.PrivateKey, *ecdh.PrivateKey (X25519), ed448.PrivateKey,
// *x448.PrivateKey, *brainpool.PrivateKey, *mldsa.PrivateKey,
// *mlkem.DecapsulationKey, *slhdsa.PrivateKey, *composite.PrivateKey or
// *composite.DecapsulationKey.
//
// The parameters of a post-quantum key have to be absent. An ML-DSA or ML-KEM
// key that carries both a seed and an expanded key is refused unless they
// agree. HSS, XMSS and XMSS^MT private keys are never returned: they are safe
// to use only with a record of the signatures already made, which this format
// does not hold. Import them with their own packages and a state store.
//
// An RSASSA-PSS or RSAES-OAEP key is returned as an *rsa.PrivateKey, without
// the restriction to that scheme; [PrivateKeyInfo.Algorithm] keeps it. Keys
// of other algorithms, DSA among them, return an error matching
// onecrypto.ErrUnsupported.
func (k *PrivateKeyInfo) Key() (crypto.PrivateKey, error) {
	alg := k.Algorithm
	if a := pqkey.ByOID(alg.Algorithm); a != nil {
		return k.postQuantum(a)
	}
	switch id := alg.Algorithm; {
	case isRSA(id):
		if id.Equal(oidRSA) && !alg.HasNullOrNoParameters() {
			return nil, malformed("RSA key parameters")
		}
		if len(k.PrivateKey) > maxRSAKeySize {
			return nil, errs.New(errs.ErrLimit, "pkcs8: RSA private key too large")
		}
		r, err := x509.ParsePKCS1PrivateKey(k.PrivateKey)
		if err != nil {
			return nil, errs.New(errs.ErrFormat, "pkcs8: invalid RSA private key")
		}
		return r, nil

	case id.Equal(oidEC):
		curve, err := namedCurve(alg.Parameters)
		if err != nil {
			return nil, err
		}
		ec, err := options{}.parseEC(k.PrivateKey)
		if err != nil {
			return nil, err
		}
		if ec.curve != nil && !ec.curve.Equal(curve) {
			return nil, malformed("EC private key: two curves")
		}
		if c := brainpoolCurve(curve); c != nil {
			if len(ec.d) > c.Size() {
				return nil, malformed("EC private key")
			}
			d := make([]byte, c.Size())
			copy(d[len(d)-len(ec.d):], ec.d)
			defer clear(d)
			return brainpool.NewPrivateKey(c, d)
		}
		var b der.Builder
		b.Sequence(func(b *der.Builder) {
			b.Int64(1)
			b.OctetString(ec.d)
			b.Explicit(0, func(b *der.Builder) { b.OID(curve) })
		})
		inner, err := b.Bytes()
		if err != nil {
			return nil, malformed("EC private key")
		}
		defer clear(inner)
		r, err := x509.ParseECPrivateKey(inner)
		if err != nil {
			return nil, unusable("EC private key or curve")
		}
		return r, nil

	case id.Equal(oidEd25519), id.Equal(oidEd448), id.Equal(oidX25519), id.Equal(oidX448):
		// RFC 8410 3 and 7: no parameters, and the key is an OCTET STRING
		// inside the privateKey OCTET STRING.
		if alg.Parameters != nil {
			return nil, malformed("key parameters")
		}
		e, err := options{}.decode(k.PrivateKey)
		if err != nil || !e.IsUniversal(der.TagOctetString) {
			return nil, malformed("private key")
		}
		s, err := e.OctetString()
		if err != nil {
			return nil, malformed("private key")
		}
		switch {
		case id.Equal(oidEd25519):
			if len(s) != ed25519.SeedSize {
				return nil, malformed("Ed25519 private key")
			}
			return ed25519.NewKeyFromSeed(s), nil
		case id.Equal(oidEd448):
			if len(s) != ed448.SeedSize {
				return nil, malformed("Ed448 private key")
			}
			return ed448.NewKeyFromSeed(s), nil
		case id.Equal(oidX25519):
			r, err := ecdh.X25519().NewPrivateKey(s)
			if err != nil {
				return nil, errs.Wrap(errs.ErrFormat, "pkcs8: invalid X25519 private key", err)
			}
			return r, nil
		}
		return x448.NewPrivateKey(s)
	}
	return nil, unusable("key algorithm " + alg.Algorithm.String())
}

// ParsePrivateKey reads an unencrypted PrivateKeyInfo and returns its key, as
// [PrivateKeyInfo.Key] does.
// A zero limits means the default limits.
func ParsePrivateKey(data []byte, limits policy.Limits) (crypto.PrivateKey, error) {
	k, err := Parse(data, limits)
	if err != nil {
		return nil, err
	}
	return k.Key()
}

// Marshal encodes a private key as an unencrypted PrivateKeyInfo. It takes
// the types [PrivateKeyInfo.Key] returns, NIST curve *ecdh.PrivateKey values
// and the ML-KEM keys of crypto/mlkem. An ML-DSA or ML-KEM key is written as
// its seed, or expanded if it has none; [MarshalForm] chooses. Keys held in
// hardware or a service cannot be written.
func Marshal(key crypto.PrivateKey) ([]byte, error) {
	var (
		alg            asn1.ObjectIdentifier
		params, secret []byte
	)
	switch k := key.(type) {
	case *rsa.PrivateKey, *ecdsa.PrivateKey, ed25519.PrivateKey, *ecdh.PrivateKey:
		out, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return nil, errs.Wrap(errs.ErrUnsupported, "pkcs8: cannot encode the key", err)
		}
		return out, nil
	case ed448.PrivateKey:
		if len(k) != ed448.PrivateKeySize {
			return nil, malformed("Ed448 private key")
		}
		alg, secret = oidEd448, octetString(k.Seed())
	case *x448.PrivateKey:
		alg, secret = oidX448, octetString(k.Bytes())
	case *brainpool.PrivateKey:
		var curve, b der.Builder
		curve.OID(k.Curve().OID())
		b.Sequence(func(b *der.Builder) {
			b.Int64(1)
			b.OctetString(k.Bytes())
			b.Explicit(1, func(b *der.Builder) { b.BitString(k.PublicKey().Bytes()) })
		})
		var err error
		if params, err = curve.Bytes(); err != nil {
			return nil, malformed("curve")
		}
		if secret, err = b.Bytes(); err != nil {
			return nil, malformed("EC private key")
		}
		alg = oidEC
	default:
		var err error
		if alg, secret, err = marshalPostQuantum(key, FormDefault); err != nil {
			return nil, err
		}
	}
	k, err := build(alg, params, secret)
	if err != nil {
		return nil, err
	}
	return k.Raw, nil
}

func octetString(v []byte) []byte {
	var b der.Builder
	b.OctetString(v)
	out, _ := b.Bytes()
	return out
}

// MarshalPublicKey encodes a public key as a SubjectPublicKeyInfo. It takes
// what x509.MarshalPKIXPublicKey takes, ed448.PublicKey, *x448.PublicKey and
// *brainpool.PublicKey, and the public keys of the mldsa, mlkem, slhdsa,
// composite, lms (HSS) and xmss packages and of crypto/mlkem.
func MarshalPublicKey(pub crypto.PublicKey) ([]byte, error) {
	var (
		alg         asn1.ObjectIdentifier
		params, key []byte
	)
	switch k := pub.(type) {
	case ed448.PublicKey:
		if len(k) != ed448.PublicKeySize {
			return nil, malformed("Ed448 public key")
		}
		alg, key = oidEd448, k
	case *x448.PublicKey:
		alg, key = oidX448, k.Bytes()
	case *brainpool.PublicKey:
		var curve der.Builder
		curve.OID(k.Curve().OID())
		params, _ = curve.Bytes()
		alg, key = oidEC, k.Bytes()
	default:
		if a, encoded, ok := pqkey.Encode(pub); ok {
			return publicKeyInfo(a.OID, nil, encoded)
		}
		out, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			return nil, errs.Wrap(errs.ErrUnsupported, "pkcs8: cannot encode the public key", err)
		}
		return out, nil
	}
	return publicKeyInfo(alg, params, key)
}

func publicKeyInfo(alg asn1.ObjectIdentifier, params, key []byte) ([]byte, error) {
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		algorithmIdentifier(b, alg, params)
		b.BitString(key)
	})
	out, err := b.Bytes()
	if err != nil {
		return nil, errs.Wrap(errs.ErrFormat, "pkcs8: cannot encode the public key", err)
	}
	return out, nil
}

// ParsePublicKey reads a SubjectPublicKeyInfo and returns the key, as
// [pkix.PublicKeyInfo.Key] does.
func ParsePublicKey(data []byte) (crypto.PublicKey, error) {
	p, err := pkix.ParsePublicKeyInfo(data)
	if err != nil {
		return nil, err
	}
	return p.Key()
}

// MarshalPublicKey returns the SubjectPublicKeyInfo of the private key,
// derived from the private key itself. An RSA key keeps the algorithm
// identifier of the private key, so that an RSASSA-PSS key stays one.
func (k *PrivateKeyInfo) MarshalPublicKey() ([]byte, error) {
	key, err := k.Key()
	if err != nil {
		return nil, err
	}
	if r, ok := key.(*rsa.PrivateKey); ok {
		return publicKeyInfo(k.Algorithm.Algorithm, k.Algorithm.Parameters, x509.MarshalPKCS1PublicKey(&r.PublicKey))
	}
	p, ok := key.(interface{ Public() crypto.PublicKey })
	if !ok {
		return nil, unusable("key")
	}
	return MarshalPublicKey(p.Public())
}

// FromPKCS1 wraps an RSAPrivateKey (RFC 8017 A.1.2) in a PrivateKeyInfo.
// A zero limits means the default limits.
func FromPKCS1(data []byte, limits policy.Limits) (*PrivateKeyInfo, error) {
	return options{Limits: limits}.fromPKCS1(data)
}

func (o options) fromPKCS1(data []byte) (*PrivateKeyInfo, error) {
	f, err := o.integers(data, 9, 10)
	if err != nil {
		return nil, err
	}
	// The optional tenth element of a multi-prime key is a SEQUENCE.
	for _, x := range f[:9] {
		if !x.IsUniversal(der.TagInteger) {
			return nil, malformed("RSA private key")
		}
	}
	return build(oidRSA, null, data)
}

func (o options) integers(data []byte, min, max int) ([]der.Element, error) {
	e, err := o.decode(data)
	if err != nil {
		return nil, err
	}
	f, err := sequence(e)
	if err != nil || len(f) < min || len(f) > max {
		return nil, malformed("private key")
	}
	return f, nil
}

// FromSEC1 converts an ECPrivateKey (SEC 1 C.4, RFC 5915), which has to name
// its curve, to a PrivateKeyInfo.
// A zero limits means the default limits.
func FromSEC1(data []byte, limits policy.Limits) (*PrivateKeyInfo, error) {
	return options{Limits: limits}.fromSEC1(data)
}

func (o options) fromSEC1(data []byte) (*PrivateKeyInfo, error) {
	ec, err := o.parseEC(data)
	if err != nil {
		return nil, err
	}
	if ec.curve == nil {
		return nil, unusable("EC private key without a curve")
	}
	var curve, inner der.Builder
	curve.OID(ec.curve)
	inner.Sequence(func(b *der.Builder) {
		b.Int64(1)
		b.OctetString(ec.d)
		b.Raw(ec.public)
	})
	params, err := curve.Bytes()
	if err != nil {
		return nil, malformed("curve")
	}
	private, err := inner.Bytes()
	if err != nil {
		return nil, malformed("EC private key")
	}
	return build(oidEC, params, private)
}

// FromDSA converts the DSA private key form of OpenSSL, a SEQUENCE of the
// version, p, q, g, y and x, to a PrivateKeyInfo.
// A zero limits means the default limits.
func FromDSA(data []byte, limits policy.Limits) (*PrivateKeyInfo, error) {
	return options{Limits: limits}.fromDSA(data)
}

func (o options) fromDSA(data []byte) (*PrivateKeyInfo, error) {
	f, err := o.integers(data, 6, 6)
	if err != nil {
		return nil, err
	}
	for _, x := range f {
		if !x.IsUniversal(der.TagInteger) {
			return nil, malformed("DSA private key")
		}
	}
	if !bytes.Equal(f[0].Content, []byte{0}) {
		return nil, malformed("DSA private key version")
	}
	var params der.Builder
	params.Sequence(func(b *der.Builder) {
		b.Raw(f[1].Raw)
		b.Raw(f[2].Raw)
		b.Raw(f[3].Raw)
	})
	p, err := params.Bytes()
	if err != nil {
		return nil, malformed("DSA parameters")
	}
	return build(oidDSA, p, f[5].Raw)
}
