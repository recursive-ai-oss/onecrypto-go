package composite

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/asn1"
	"io"
	"slices"

	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/ed448"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/mldsa"
)

// SignatureAlgorithm is one of the composite ML-DSA algorithms of
// draft-ietf-lamps-pq-composite-sigs-19 section 6.
type SignatureAlgorithm uint8

// The composite signature algorithms. PSS and PKCS15 name the RSA signature
// scheme, the last part of a name the hash that the message is reduced with.
const (
	MLDSA44_RSA2048_PSS_SHA256 SignatureAlgorithm = iota + 1
	MLDSA44_RSA2048_PKCS15_SHA256
	MLDSA44_Ed25519_SHA512
	MLDSA44_ECDSA_P256_SHA256
	MLDSA65_RSA3072_PSS_SHA512
	MLDSA65_RSA3072_PKCS15_SHA512
	MLDSA65_RSA4096_PSS_SHA512
	MLDSA65_RSA4096_PKCS15_SHA512
	MLDSA65_ECDSA_P256_SHA512
	MLDSA65_ECDSA_P384_SHA512
	MLDSA65_ECDSA_BrainpoolP256r1_SHA512
	MLDSA65_Ed25519_SHA512
	MLDSA87_ECDSA_P384_SHA512
	MLDSA87_ECDSA_BrainpoolP384r1_SHA512
	MLDSA87_Ed448_SHAKE256
	MLDSA87_RSA3072_PSS_SHA512
	MLDSA87_RSA4096_PSS_SHA512
	MLDSA87_ECDSA_P521_SHA512
)

// The pre-hashes of the message. SHAKE256 gives 64 bytes.
const (
	phSHA256 = iota + 1
	phSHA512
	phSHAKE256
)

type signatureInfo struct {
	name, label string // label without its common "COMPSIG-"
	ph          int
	pq          func() *mldsa.Parameters
	trad        traditional
}

var (
	pss2048  = traditional{kind: rsaPSS, bits: 2048, hash: crypto.SHA256}
	pss3072  = traditional{kind: rsaPSS, bits: 3072, hash: crypto.SHA256}
	pss4096  = traditional{kind: rsaPSS, bits: 4096, hash: crypto.SHA384}
	ed25519T = traditional{kind: edwards25519}
	ed448T   = traditional{kind: edwards448}
)

func ec(c *curve, h crypto.Hash) traditional { return traditional{kind: ecdsaSig, curve: c, hash: h} }

func pkcs15(bits int, h crypto.Hash) traditional {
	return traditional{kind: rsaPKCS1, bits: bits, hash: h}
}

// signatures is indexed by SignatureAlgorithm. The object identifiers are
// 1.3.6.1.5.5.7.6.37 onwards, in the same order.
var signatures = [...]signatureInfo{
	{},
	{"MLDSA44-RSA2048-PSS-SHA256", "MLDSA44-RSA2048-PSS-SHA256", phSHA256, mldsa.MLDSA44, pss2048},
	{"MLDSA44-RSA2048-PKCS15-SHA256", "MLDSA44-RSA2048-PKCS15-SHA256", phSHA256, mldsa.MLDSA44, pkcs15(2048, crypto.SHA256)},
	{"MLDSA44-Ed25519-SHA512", "MLDSA44-Ed25519-SHA512", phSHA512, mldsa.MLDSA44, ed25519T},
	{"MLDSA44-ECDSA-P256-SHA256", "MLDSA44-ECDSA-P256-SHA256", phSHA256, mldsa.MLDSA44, ec(p256, crypto.SHA256)},
	{"MLDSA65-RSA3072-PSS-SHA512", "MLDSA65-RSA3072-PSS-SHA512", phSHA512, mldsa.MLDSA65, pss3072},
	{"MLDSA65-RSA3072-PKCS15-SHA512", "MLDSA65-RSA3072-PKCS15-SHA512", phSHA512, mldsa.MLDSA65, pkcs15(3072, crypto.SHA256)},
	{"MLDSA65-RSA4096-PSS-SHA512", "MLDSA65-RSA4096-PSS-SHA512", phSHA512, mldsa.MLDSA65, pss4096},
	{"MLDSA65-RSA4096-PKCS15-SHA512", "MLDSA65-RSA4096-PKCS15-SHA512", phSHA512, mldsa.MLDSA65, pkcs15(4096, crypto.SHA384)},
	{"MLDSA65-ECDSA-P256-SHA512", "MLDSA65-ECDSA-P256-SHA512", phSHA512, mldsa.MLDSA65, ec(p256, crypto.SHA256)},
	{"MLDSA65-ECDSA-P384-SHA512", "MLDSA65-ECDSA-P384-SHA512", phSHA512, mldsa.MLDSA65, ec(p384, crypto.SHA384)},
	{"MLDSA65-ECDSA-brainpoolP256r1-SHA512", "MLDSA65-ECDSA-BP256-SHA512", phSHA512, mldsa.MLDSA65, ec(bp256, crypto.SHA256)},
	{"MLDSA65-Ed25519-SHA512", "MLDSA65-Ed25519-SHA512", phSHA512, mldsa.MLDSA65, ed25519T},
	{"MLDSA87-ECDSA-P384-SHA512", "MLDSA87-ECDSA-P384-SHA512", phSHA512, mldsa.MLDSA87, ec(p384, crypto.SHA384)},
	{"MLDSA87-ECDSA-brainpoolP384r1-SHA512", "MLDSA87-ECDSA-BP384-SHA512", phSHA512, mldsa.MLDSA87, ec(bp384, crypto.SHA384)},
	{"MLDSA87-Ed448-SHAKE256", "MLDSA87-Ed448-SHAKE256", phSHAKE256, mldsa.MLDSA87, ed448T},
	{"MLDSA87-RSA3072-PSS-SHA512", "MLDSA87-RSA3072-PSS-SHA512", phSHA512, mldsa.MLDSA87, pss3072},
	{"MLDSA87-RSA4096-PSS-SHA512", "MLDSA87-RSA4096-PSS-SHA512", phSHA512, mldsa.MLDSA87, pss4096},
	{"MLDSA87-ECDSA-P521-SHA512", "MLDSA87-ECDSA-P521-SHA512", phSHA512, mldsa.MLDSA87, ec(p521, crypto.SHA512)},
}

// SignatureAlgorithms returns every composite signature algorithm.
func SignatureAlgorithms() []SignatureAlgorithm {
	out := make([]SignatureAlgorithm, len(signatures)-1)
	for i := range out {
		out[i] = SignatureAlgorithm(i + 1)
	}
	return out
}

func (a SignatureAlgorithm) info() (*signatureInfo, error) {
	if a == 0 || int(a) >= len(signatures) {
		return nil, errAlgorithm
	}
	return &signatures[a], nil
}

// String returns the name the draft gives the algorithm, without "id-", or ""
// for a value that is not one of the constants.
func (a SignatureAlgorithm) String() string {
	i, err := a.info()
	if err != nil {
		return ""
	}
	return i.name
}

// OID returns the object identifier of the algorithm, which names both the key
// and the signature (section 5), or nil for a value that is not one of the
// constants.
func (a SignatureAlgorithm) OID() asn1.ObjectIdentifier {
	if _, err := a.info(); err != nil {
		return nil
	}
	return asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 36 + int(a)}
}

// PreHash is the hash the algorithm applies to a message before signing it,
// which protocols such as CMS use for their message digest too. It is zero for
// SHAKE256 with 64 octets of output, which crypto.Hash has no value for, and
// for a value that is no algorithm.
func (a SignatureAlgorithm) PreHash() crypto.Hash {
	i, err := a.info()
	if err != nil {
		return 0
	}
	switch i.ph {
	case phSHA256:
		return crypto.SHA256
	case phSHA512:
		return crypto.SHA512
	}
	return 0
}

// PublicKey is a composite ML-DSA public key.
type PublicKey struct {
	alg  SignatureAlgorithm
	pq   *mldsa.PublicKey
	trad crypto.PublicKey
	enc  []byte
}

// NewPublicKey decodes a public key: the ML-DSA key followed by the
// traditional one (section 4.1). The encoding is kept, and only the one the
// draft gives is accepted.
func NewPublicKey(alg SignatureAlgorithm, encoded []byte) (*PublicKey, error) {
	i, err := alg.info()
	if err != nil {
		return nil, err
	}
	n := i.pq().PublicKeySize()
	if len(encoded) <= n || len(encoded) > n+1024 {
		return nil, errPublicKey
	}
	pq, err := mldsa.NewPublicKey(i.pq(), encoded[:n])
	if err != nil {
		return nil, errPublicKey
	}
	trad, err := i.trad.parsePublic(encoded[n:])
	if err != nil {
		return nil, err
	}
	return &PublicKey{alg, pq, trad, bytes.Clone(encoded)}, nil
}

// Algorithm returns the algorithm of the key.
func (pk *PublicKey) Algorithm() SignatureAlgorithm { return pk.alg }

// Bytes returns the encoding of the key.
func (pk *PublicKey) Bytes() []byte { return bytes.Clone(pk.enc) }

// Equal reports whether pk and x are the same key.
func (pk *PublicKey) Equal(x crypto.PublicKey) bool {
	o, ok := x.(*PublicKey)
	return ok && o != nil && pk.alg == o.alg && bytes.Equal(pk.enc, o.enc)
}

// PrivateKey is a composite ML-DSA private key. It implements crypto.Signer and
// is safe for concurrent use.
type PrivateKey struct {
	pub  *PublicKey
	pq   *mldsa.PrivateKey
	trad any
	enc  []byte
}

// String does not show the key, so that printing or logging does not leak it.
func (PrivateKey) String() string { return "composite ML-DSA private key" }

// GoString does the same for %#v.
func (v PrivateKey) GoString() string { return v.String() }

// NewPrivateKey decodes a private key: the 32-byte ML-DSA seed followed by the
// traditional private key (section 4.2).
func NewPrivateKey(alg SignatureAlgorithm, encoded []byte) (*PrivateKey, error) {
	i, err := alg.info()
	if err != nil {
		return nil, err
	}
	if len(encoded) <= mldsa.SeedSize || len(encoded) > maxPrivateKeySize {
		return nil, errPrivateKey
	}
	pq, err := mldsa.NewPrivateKey(i.pq(), encoded[:mldsa.SeedSize])
	if err != nil {
		return nil, errPrivateKey
	}
	trad, public, err := i.trad.parsePrivate(encoded[mldsa.SeedSize:])
	if err != nil {
		return nil, err
	}
	pub, err := NewPublicKey(alg, append(pq.PublicKey().Bytes(), public...))
	if err != nil {
		return nil, errPrivateKey
	}
	return &PrivateKey{pub, pq, trad, bytes.Clone(encoded)}, nil
}

// GenerateKey makes a new key from crypto/rand, with fresh keys for both
// components as section 3.1 requires.
func GenerateKey(alg SignatureAlgorithm) (*PrivateKey, error) {
	i, err := alg.info()
	if err != nil {
		return nil, err
	}
	seed := make([]byte, mldsa.SeedSize)
	rand.Read(seed)
	trad, err := i.trad.generate()
	if err != nil {
		return nil, err
	}
	enc := append(seed, trad...)
	defer clear(enc)
	defer clear(trad)
	return NewPrivateKey(alg, enc)
}

// Algorithm returns the algorithm of the key.
func (sk *PrivateKey) Algorithm() SignatureAlgorithm { return sk.pub.alg }

// Bytes returns the encoding of the key. It is secret.
func (sk *PrivateKey) Bytes() []byte { return bytes.Clone(sk.enc) }

// PublicKey returns the public key.
func (sk *PrivateKey) PublicKey() *PublicKey { return sk.pub }

// Public returns the public key, a [*PublicKey].
func (sk *PrivateKey) Public() crypto.PublicKey { return sk.pub }

// Equal reports whether sk and x are the same key, comparing in constant time.
func (sk *PrivateKey) Equal(x crypto.PrivateKey) bool {
	o, ok := x.(*PrivateKey)
	return ok && o != nil && sk.pub.alg == o.pub.alg && subtle.ConstantTimeCompare(sk.enc, o.enc) == 1
}

// Options carries the application context of a signature. It implements
// crypto.SignerOpts.
type Options struct {
	// Context binds a signature to a use; at most 255 bytes, empty by default.
	Context string
}

// HashFunc returns 0: the message is signed, not a digest of it.
func (*Options) HashFunc() crypto.Hash { return 0 }

// representative is M' of section 3.2:
// Prefix || Label || len(ctx) || ctx || PH(M).
func (i *signatureInfo) representative(message []byte, context string) ([]byte, error) {
	if len(context) > 255 {
		return nil, errs.New(errs.ErrFormat, "composite: context longer than 255 bytes")
	}
	m := []byte("CompositeAlgorithmSignatures2025COMPSIG-")
	m = append(m, i.label...)
	m = append(m, byte(len(context)))
	m = append(m, context...)
	switch i.ph {
	case phSHA256:
		return append(m, digest(crypto.SHA256, message)...), nil
	case phSHA512:
		return append(m, digest(crypto.SHA512, message)...), nil
	}
	return append(m, sha3.SumSHAKE256(message, 64)...), nil
}

func digest(h crypto.Hash, message []byte) []byte {
	d := h.New()
	d.Write(message)
	return d.Sum(nil)
}

// Sign signs message, which is the message itself and not a digest of it. opts
// may be nil or crypto.Hash(0) for an empty context, or an [*Options]; any
// other hash is refused, as are the options of another package, whose context
// would be lost. The result is the ML-DSA signature followed by the
// traditional one. The rand argument is not used: randomness comes from
// crypto/rand.
func (sk *PrivateKey) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	var context string
	switch o := opts.(type) {
	case nil:
	case *Options:
		if o != nil {
			context = o.Context
		}
	case crypto.Hash:
		if o != 0 {
			return nil, errs.New(errs.ErrUnsupported, "composite: sign the message, not a digest of it")
		}
	default:
		// Accepting them would silently drop a context they carry.
		return nil, errs.New(errs.ErrUnsupported, "composite: the options must be nil, crypto.Hash(0) or *Options")
	}
	i, err := sk.pub.alg.info()
	if err != nil {
		return nil, err
	}
	m, err := i.representative(message, context)
	if err != nil {
		return nil, err
	}
	// The label is the context of the ML-DSA signature.
	pq, err := sk.pq.Sign(nil, m, &mldsa.Options{Context: "COMPSIG-" + i.label})
	if err != nil {
		return nil, err
	}
	trad, err := i.trad.sign(sk.trad, m)
	if err != nil {
		return nil, err
	}
	return slices.Concat(pq, trad), nil
}

func (t traditional) sign(key any, m []byte) (signature []byte, err error) {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		if t.kind == rsaPSS {
			signature, err = rsa.SignPSS(rand.Reader, k, t.hash, digest(t.hash, m),
				&rsa.PSSOptions{SaltLength: t.hash.Size(), Hash: t.hash})
		} else {
			signature, err = rsa.SignPKCS1v15(rand.Reader, k, t.hash, digest(t.hash, m))
		}
	case *ecdsa.PrivateKey:
		signature, err = ecdsa.SignASN1(rand.Reader, k, digest(t.hash, m))
	case *brainpool.PrivateKey:
		signature, err = brainpool.SignASN1(rand.Reader, k, digest(t.hash, m))
	case ed25519.PrivateKey:
		return ed25519.Sign(k, m), nil
	case ed448.PrivateKey:
		return ed448.Sign(k, m), nil
	default:
		return nil, errPrivateKey
	}
	if err != nil {
		return nil, errs.Wrap(errs.ErrPolicy, "composite: signing failed", err)
	}
	return signature, nil
}

func (t traditional) verify(key crypto.PublicKey, m, signature []byte) bool {
	switch k := key.(type) {
	case *rsa.PublicKey:
		if t.kind == rsaPSS {
			// Section 6.1 fixes the salt length, so it is not guessed.
			return rsa.VerifyPSS(k, t.hash, digest(t.hash, m), signature,
				&rsa.PSSOptions{SaltLength: t.hash.Size(), Hash: t.hash}) == nil
		}
		return rsa.VerifyPKCS1v15(k, t.hash, digest(t.hash, m), signature) == nil
	case *ecdsa.PublicKey:
		return ecdsa.VerifyASN1(k, digest(t.hash, m), signature)
	case *brainpool.PublicKey:
		return brainpool.VerifyASN1(k, digest(t.hash, m), signature)
	case ed25519.PublicKey:
		return ed25519.Verify(k, m, signature)
	case ed448.PublicKey:
		return ed448.Verify(k, m, signature)
	}
	return false
}

// Verify checks a signature of message under pk, with the context of opts; nil
// opts means an empty context. Both halves have to verify. A signature that
// does not, whatever is wrong with it, gives onecrypto.ErrTampered; a missing
// key gives onecrypto.ErrWrongKey and too long a context onecrypto.ErrFormat.
func Verify(pk *PublicKey, message, signature []byte, opts *Options) error {
	if pk == nil {
		return errs.New(errs.ErrWrongKey, "composite: no public key")
	}
	i, err := pk.alg.info()
	if err != nil {
		return err
	}
	var context string
	if opts != nil {
		context = opts.Context
	}
	m, err := i.representative(message, context)
	if err != nil {
		return err
	}
	bad := errs.New(errs.ErrTampered, "composite: signature does not verify")
	n := i.pq().SignatureSize()
	if len(signature) <= n {
		return bad
	}
	if mldsa.Verify(pk.pq, m, signature[:n], &mldsa.Options{Context: "COMPSIG-" + i.label}) != nil ||
		!i.trad.verify(pk.trad, m, signature[n:]) {
		return bad
	}
	return nil
}
