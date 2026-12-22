package pkix

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"io"
	"slices"

	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/ed448"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/msgsign"
	"recursiveai.org/go/onecrypto/internal/pqkey"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/x448"
)

// NewPublicKeyInfo encodes a public key: an RSA, ECDSA, Ed25519 or X25519 key
// of the standard library, or an Ed448, X448 or Brainpool key of this module.
func NewPublicKeyInfo(pub crypto.PublicKey) (PublicKeyInfo, error) {
	unsupported := errs.New(errs.ErrUnsupported, "pkix: public key type not supported")
	var id, curve asn1.ObjectIdentifier
	var key []byte
	switch k := pub.(type) {
	case ed448.PublicKey:
		if len(k) != ed448.PublicKeySize {
			return PublicKeyInfo{}, malformed("Ed448 public key")
		}
		id, key = oidEd448, k
	case *x448.PublicKey:
		if k == nil {
			return PublicKeyInfo{}, unsupported
		}
		id, key = oidX448, k.Bytes()
	case *brainpool.PublicKey:
		if k == nil {
			return PublicKeyInfo{}, unsupported
		}
		id, curve, key = oidECPublicKey, k.Curve().OID(), k.Bytes()
	case *rsa.PublicKey, *ecdsa.PublicKey, ed25519.PublicKey, *ecdh.PublicKey:
		raw, err := x509.MarshalPKIXPublicKey(k)
		if err != nil {
			return PublicKeyInfo{}, errs.Wrap(errs.ErrUnsupported, "pkix: public key not supported", err)
		}
		return ParsePublicKeyInfo(raw)
	default:
		a, encoded, ok := pqkey.Encode(pub)
		if !ok {
			return PublicKeyInfo{}, unsupported
		}
		id, key = a.OID, encoded
	}
	raw, err := encode("public key", func(b *der.Builder) error {
		b.Sequence(func(b *der.Builder) {
			b.Sequence(func(b *der.Builder) {
				b.OID(id)
				if curve != nil {
					b.OID(curve)
				}
			})
			b.BitString(key)
		})
		return nil
	})
	if err != nil {
		return PublicKeyInfo{}, err
	}
	return ParsePublicKeyInfo(raw)
}

// KeyType names the algorithm of a public key.
type KeyType string

// The key types [PublicKeyInfo.KeyType] tells apart. Any other is KeyUnknown.
const (
	KeyRSA     KeyType = "rsa"
	KeyRSAPSS  KeyType = "rsa-pss"
	KeyRSAOAEP KeyType = "rsa-oaep"
	KeyEC      KeyType = "ec"
	KeyEd25519 KeyType = "ed25519"
	KeyEd448   KeyType = "ed448"
	KeyX25519  KeyType = "x25519"
	KeyX448    KeyType = "x448"
	// The post-quantum families. The parameter set is in the algorithm
	// identifier or, for the hash-based ones, in the key.
	KeyMLDSA          KeyType = pqkey.MLDSA
	KeyMLKEM          KeyType = pqkey.MLKEM
	KeySLHDSA         KeyType = pqkey.SLHDSA
	KeyCompositeMLDSA KeyType = pqkey.CompositeMLDSA
	KeyCompositeMLKEM KeyType = pqkey.CompositeMLKEM
	KeyHSSLMS         KeyType = pqkey.HSS
	KeyXMSS           KeyType = pqkey.XMSS
	KeyXMSSMT         KeyType = pqkey.XMSSMT
	KeyUnknown        KeyType = "unknown"
)

var oidX25519 = asn1.ObjectIdentifier{1, 3, 101, 110}

var keyTypes = []struct {
	oid  asn1.ObjectIdentifier
	kind KeyType
	bits int
}{
	{oidRSAEncryption, KeyRSA, 0},
	{oidRSAPSS, KeyRSAPSS, 0},
	{oidRSAOAEP, KeyRSAOAEP, 0},
	{oidECPublicKey, KeyEC, 0},
	{oidEd25519, KeyEd25519, 256},
	{oidEd448, KeyEd448, 456},
	{oidX25519, KeyX25519, 256},
	{oidX448, KeyX448, 448},
}

// KeyType returns the algorithm of the key, going by its identifier alone.
func (p PublicKeyInfo) KeyType() KeyType {
	for _, t := range keyTypes {
		if t.oid.Equal(p.Algorithm.Algorithm) {
			return t.kind
		}
	}
	if a := pqkey.ByOID(p.Algorithm.Algorithm); a != nil {
		return KeyType(a.Family)
	}
	return KeyUnknown
}

// Curve returns the named curve of an EC key.
func (p PublicKeyInfo) Curve() (asn1.ObjectIdentifier, bool) {
	if p.KeyType() != KeyEC {
		return nil, false
	}
	e, err := parseOptions.Decode(p.Algorithm.Parameters)
	if err != nil {
		return nil, false
	}
	id, err := oidOf(e)
	return id, err == nil
}

var curveBits = map[string]int{
	"1.3.132.0.33": 224, "1.2.840.10045.3.1.7": 256, "1.3.132.0.34": 384, "1.3.132.0.35": 521,
	"1.3.36.3.3.2.8.1.1.7": 256, "1.3.36.3.3.2.8.1.1.11": 384, "1.3.36.3.3.2.8.1.1.13": 512,
}

// Bits returns the size of the key: the modulus of an RSA key, the field of a
// curve, or the length of an Edwards or Montgomery key. It is 0 when unknown and
// for the post-quantum keys, whose strength is not a length.
func (p PublicKeyInfo) Bits() int {
	switch p.KeyType() {
	case KeyRSA, KeyRSAPSS, KeyRSAOAEP:
		if k, err := x509.ParsePKCS1PublicKey(p.PublicKey); err == nil {
			return k.N.BitLen()
		}
		return 0
	case KeyEC:
		if c, ok := p.Curve(); ok {
			return curveBits[c.String()]
		}
		return 0
	}
	for _, t := range keyTypes {
		if t.oid.Equal(p.Algorithm.Algorithm) {
			return t.bits
		}
	}
	return 0
}

// publicKey is Key, reading the RSA keys that have identifiers of their own
// too. Their restrictions are for the caller to apply.
func (p PublicKeyInfo) publicKey() (crypto.PublicKey, error) {
	if t := p.KeyType(); t == KeyRSAPSS || t == KeyRSAOAEP {
		k, err := x509.ParsePKCS1PublicKey(p.PublicKey)
		if err != nil {
			return nil, errs.Wrap(errs.ErrFormat, "pkix: malformed RSA public key", err)
		}
		return k, nil
	}
	return p.Key()
}

// holds reports whether p is the public key pub.
func (p PublicKeyInfo) holds(pub crypto.PublicKey) bool {
	k, err := p.publicKey()
	if err != nil {
		return false
	}
	e, ok := k.(interface{ Equal(crypto.PublicKey) bool })
	return ok && e.Equal(pub)
}

// SignatureOptions chooses how to sign. A nil *SignatureOptions is the zero
// value: RSA with PKCS #1 v1.5 (RSASSA-PSS for an RSA-PSS key) and SHA-256,
// ECDSA with the hash of the size of the curve, and the Standard policy.
// Signatures over MD5, SHA-1 or SHA-224 are never made.
type SignatureOptions struct {
	// Hash is the message hash for RSA and ECDSA; 0 means the default. It is
	// left 0 for Ed25519 and Ed448.
	Hash crypto.Hash
	// PSS selects RSASSA-PSS, with MGF1 on the same hash and a salt as long as
	// the digest.
	PSS bool
	// Policy refuses weak keys and hashes for new signatures. Nil means
	// policy.Standard.
	Policy *policy.Policy
	// Rand is for tests only. Nil means crypto/rand. Newer Go versions may
	// ignore it.
	Rand io.Reader
}

func (o *SignatureOptions) value() SignatureOptions {
	if o == nil {
		return SignatureOptions{}
	}
	return *o
}

func (o *SignatureOptions) random() io.Reader {
	if o == nil || o.Rand == nil {
		return rand.Reader
	}
	return o.Rand
}

// chooseScheme decides how the key signs.
func chooseScheme(key PublicKeyInfo, pub crypto.PublicKey, o SignatureOptions) (scheme, AlgorithmIdentifier, error) {
	var s scheme
	var none AlgorithmIdentifier
	mismatch := errs.New(errs.ErrWrongKey, "pkix: the options do not fit the signing key")
	h := o.Hash
	switch k := pub.(type) {
	case *rsa.PublicKey:
		s.kind = kindRSA
		if o.PSS || key.KeyType() == KeyRSAPSS {
			s.kind = kindPSS
			if h == 0 && key.KeyType() == KeyRSAPSS && key.Algorithm.Parameters != nil {
				r, err := pssParameters(key.Algorithm.Parameters)
				if err != nil {
					return s, none, err
				}
				h = r.hash
			}
		}
		if h == 0 {
			h = crypto.SHA256
		}
	case *ecdsa.PublicKey:
		s.kind = kindECDSA
		if h == 0 {
			h = curveHash(k.Curve.Params().BitSize)
		}
	case *brainpool.PublicKey:
		s.kind = kindECDSA
		if h == 0 {
			h = curveHash(curveBits[k.Curve().OID().String()])
		}
	case ed25519.PublicKey:
		s.kind = kindEd25519
	case ed448.PublicKey:
		s.kind = kindEd448
	default:
		a, _, ok := pqkey.Encode(pub)
		if !ok || !a.Signs {
			return s, none, errs.New(errs.ErrUnsupported, "pkix: key type cannot sign")
		}
		s.kind, s.oid = kindPostQuantum, a.OID
	}
	if o.PSS && s.kind != kindPSS || h != 0 && (s.kind == kindEd25519 || s.kind == kindEd448 || s.kind == kindPostQuantum) {
		return s, none, mismatch
	}
	s.hash = h
	// MD5, SHA-1 and SHA-224 signatures are read, never made, whatever the
	// policy says.
	if readOnly(h) {
		return s, none, errs.New(errs.ErrPolicy, "pkix: the hash is not used for new signatures")
	}
	if err := o.Policy.CheckKey(pub, policy.Sign, timeZero).Err(); err != nil {
		return s, none, err
	}
	if h != 0 {
		if err := o.Policy.Check(policy.HashAlgorithm(h), policy.Sign, timeZero).Err(); err != nil {
			return s, none, err
		}
	}
	if s.kind == kindPSS {
		s.mgf, s.salt = h, h.Size()
		a, err := pssAlgorithm(h)
		if err != nil {
			return s, none, err
		}
		return s, a, nil
	}
	if s.kind == kindPostQuantum {
		return s, AlgorithmIdentifier{Algorithm: s.oid}, nil
	}
	for _, a := range signatureAlgorithms {
		if a.kind == s.kind && a.hash == h {
			out := AlgorithmIdentifier{Algorithm: a.oid}
			// RFC 4055 5.
			if s.kind == kindRSA {
				out.Parameters = []byte{5, 0}
			}
			return s, out, nil
		}
	}
	return s, none, errs.New(errs.ErrUnsupported, "pkix: hash not usable for signing")
}

// readOnly reports whether the hash is for checking old signatures only.
func readOnly(h crypto.Hash) bool { return h == crypto.MD5 || h == crypto.SHA1 || h == crypto.SHA224 }

func curveHash(bits int) crypto.Hash {
	switch {
	case bits <= 256:
		return crypto.SHA256
	case bits <= 384:
		return crypto.SHA384
	}
	return crypto.SHA512
}

// pssAlgorithm is the identifier of RSASSA-PSS with one hash throughout and a
// salt of its length (RFC 4055 3.1).
func pssAlgorithm(h crypto.Hash) (AlgorithmIdentifier, error) {
	var id asn1.ObjectIdentifier
	for _, x := range hashOIDs {
		if x.hash == h {
			id = x.oid
		}
	}
	if id == nil {
		return AlgorithmIdentifier{}, errs.New(errs.ErrUnsupported, "pkix: hash not usable with RSASSA-PSS")
	}
	hashID := func(b *der.Builder) {
		b.Sequence(func(b *der.Builder) {
			b.OID(id)
			b.Null()
		})
	}
	params, err := encode("RSASSA-PSS parameters", func(b *der.Builder) error {
		b.Sequence(func(b *der.Builder) {
			b.Explicit(0, hashID)
			b.Explicit(1, func(b *der.Builder) {
				b.Sequence(func(b *der.Builder) {
					b.OID(oidMGF1)
					hashID(b)
				})
			})
			b.Explicit(2, func(b *der.Builder) { b.Int64(int64(h.Size())) })
		})
		return nil
	})
	return AlgorithmIdentifier{Algorithm: oidRSAPSS, Parameters: params}, err
}

func writeAlgorithm(b *der.Builder, a AlgorithmIdentifier) {
	b.Sequence(func(b *der.Builder) {
		b.OID(a.Algorithm)
		b.Raw(a.Parameters)
	})
}

// preparedKind says which structure a Prepared completes, so that the state of
// one cannot be completed as another.
type preparedKind int

const (
	preparedCertificate preparedKind = iota + 1
	preparedRequest
	preparedCRL
	preparedAttributeCertificate
	preparedMessage
)

// Prepared is a structure waiting for its signature: the first half of signing
// in two steps, for a key that is elsewhere. Sign [Prepared.ToSign] with the
// options of [Prepared.SignerOpts] and give the signature to the Complete
// method for the structure. It serialises with [Prepared.MarshalBinary] and
// holds no secret.
type Prepared struct {
	kind      preparedKind
	algorithm AlgorithmIdentifier
	key       PublicKeyInfo
	tbs       []byte
	scheme    scheme
}

// Message returns the octets the signature covers.
func (p *Prepared) Message() []byte { return bytes.Clone(p.tbs) }

// Algorithm returns the algorithm the signature will be made with, for a
// message that has to name it inside the signed part.
func (p *Prepared) Algorithm() AlgorithmIdentifier {
	return AlgorithmIdentifier{Algorithm: slices.Clone(p.algorithm.Algorithm), Parameters: bytes.Clone(p.algorithm.Parameters)}
}

// ToSign returns what a crypto.Signer is given: the digest of the message for
// RSA and ECDSA, the message itself for Ed25519, Ed448 and the post-quantum
// algorithms.
func (p *Prepared) ToSign() []byte {
	if p.scheme.hash == 0 {
		return bytes.Clone(p.tbs)
	}
	return digest(p.scheme.hash, p.tbs)
}

// SignerOpts returns the options a crypto.Signer is given.
func (p *Prepared) SignerOpts() crypto.SignerOpts {
	if p.scheme.kind == kindPSS {
		return &rsa.PSSOptions{SaltLength: p.scheme.salt, Hash: p.scheme.hash}
	}
	return p.scheme.hash
}

// sign runs both halves with a signer.
func (p *Prepared) sign(signer crypto.Signer, o *SignatureOptions) ([]byte, error) {
	signature, err := msgsign.Sign(signer, o.random(), p.tbs, p.ToSign(), p.SignerOpts())
	if err != nil {
		return nil, errs.Wrap(errs.ErrWrongKey, "pkix: the signer failed", err)
	}
	return signature, nil
}

// complete checks the signature and assembles the signed structure.
func (p *Prepared) complete(kind preparedKind, signature []byte) ([]byte, error) {
	if p == nil || p.kind != kind {
		return nil, errs.New(errs.ErrFormat, "pkix: the prepared state is for another structure")
	}
	// A wrong signature, from the wrong key or a faulty device, must not leave
	// here. The policy was asked when the state was prepared; reading a state
	// does not loosen it.
	if _, err := p.key.Verify(p.algorithm, p.tbs, signature, nil); err != nil {
		return nil, err
	}
	return encode("signed structure", func(b *der.Builder) error {
		b.Sequence(func(b *der.Builder) {
			b.Raw(p.tbs)
			writeAlgorithm(b, p.algorithm)
			b.BitString(signature)
		})
		return nil
	})
}

// newPrepared chooses the scheme for the key and builds the structure with the
// identifier it needs inside.
func newPrepared(kind preparedKind, key PublicKeyInfo, o *SignatureOptions,
	tbs func(b *der.Builder, algorithm AlgorithmIdentifier) error) (*Prepared, error) {
	pub, err := key.publicKey()
	if err != nil {
		return nil, err
	}
	s, algorithm, err := chooseScheme(key, pub, o.value())
	if err != nil {
		return nil, err
	}
	// The restrictions of an RSA-PSS key apply to new signatures too.
	if _, err := key.signingKey(s); err != nil {
		return nil, err
	}
	raw, err := encode("structure", func(b *der.Builder) error { return tbs(b, algorithm) })
	if err != nil {
		return nil, err
	}
	return &Prepared{kind: kind, algorithm: algorithm, key: key, tbs: raw, scheme: s}, nil
}

// signerKeyInfo is the key info of a signer.
func signerKeyInfo(signer crypto.Signer) (PublicKeyInfo, error) {
	if signer == nil {
		return PublicKeyInfo{}, errs.New(errs.ErrWrongKey, "pkix: no signer")
	}
	return NewPublicKeyInfo(signer.Public())
}

// issuerKey returns the issuer's key info, having checked that the signer
// holds it.
func issuerKey(issuer *Certificate, signer crypto.Signer) (PublicKeyInfo, error) {
	if signer == nil || !issuer.PublicKey.holds(signer.Public()) {
		return PublicKeyInfo{}, errs.New(errs.ErrWrongKey, "pkix: the signer does not hold the issuer's key")
	}
	return issuer.PublicKey, nil
}

const preparedVersion = 1

// MarshalBinary encodes the state.
func (p *Prepared) MarshalBinary() ([]byte, error) {
	return encode("prepared state", func(b *der.Builder) error {
		b.Sequence(func(b *der.Builder) {
			b.Int64(preparedVersion)
			b.Int64(int64(p.kind))
			writeAlgorithm(b, p.algorithm)
			b.Raw(p.key.der())
			b.OctetString(p.tbs)
		})
		return nil
	})
}

// ParsePrepared reads a state written by [Prepared.MarshalBinary]. Whoever can
// change a state can change what gets signed, so keep it from others and look
// at [Prepared.Message] before signing for someone else.
func ParsePrepared(data []byte) (*Prepared, error) {
	const what = "prepared state"
	e, err := decodeCopy(data, maxPreparedSize, what)
	if err != nil {
		return nil, err
	}
	f, err := sequence(e, 5, 5, what)
	if err != nil {
		return nil, err
	}
	bad := malformed(what)
	if v, err := f[0].Int64(); err != nil || !f[0].IsUniversal(der.TagInteger) || v != preparedVersion {
		return nil, errs.New(errs.ErrUnsupported, "pkix: unknown version of a prepared state")
	}
	kind, err := f[1].Int64()
	if err != nil || !f[1].IsUniversal(der.TagInteger) || kind < int64(preparedCertificate) || kind > int64(preparedMessage) {
		return nil, bad
	}
	p := &Prepared{kind: preparedKind(kind)}
	if p.algorithm, err = ParseAlgorithmIdentifier(f[2]); err != nil {
		return nil, err
	}
	if p.key, err = publicKeyOf(f[3]); err != nil {
		return nil, err
	}
	if p.tbs, err = octetsOf(f[4], what); err != nil {
		return nil, err
	}
	if tbs, err := decodeCRL(p.tbs, maxPreparedSize); err != nil || !tbs.IsUniversal(der.TagSequence) {
		return nil, bad
	}
	if p.scheme, err = schemeOf(p.algorithm); err != nil {
		return nil, err
	}
	// A state is no way around what preparing one refuses.
	if readOnly(p.scheme.hash) || readOnly(p.scheme.mgf) {
		return nil, errs.New(errs.ErrPolicy, "pkix: the hash is not used for new signatures")
	}
	if _, err := p.key.signingKey(p.scheme); err != nil {
		return nil, err
	}
	return p, nil
}

const maxPreparedSize = 64 << 20
