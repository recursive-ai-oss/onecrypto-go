// Package brainpool implements ECDSA and ECDH on the curves brainpoolP256r1,
// brainpoolP384r1 and brainpoolP512r1 of RFC 5639.
//
// These curves have their own key types. Do not put their private keys into
// crypto/ecdsa with an elliptic.Curve of your own: the standard library does
// that only through a deprecated path that does not run in constant time.
//
// Operations on private keys run in constant time. Verification handles public
// values only and does not.
//
// Signatures use the nonce of RFC 6979 with fresh randomness added to it, as
// its section 3.6 allows, so that neither a weak random source nor a fault in
// one of two equal computations gives the key away. Signing with a nil random
// source is deterministic, as in crypto/ecdsa.
//
// Points are read in uncompressed form only (SEC 1 2.3.3). The standard library
// has no Brainpool curves; this code is not part of the Go Cryptographic Module
// and has not had an independent security audit.
package brainpool

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/asn1"
	"hash"
	"io"
	"slices"
	"sync"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/keyapi"
	"recursiveai.org/go/onecrypto/internal/weierstrass"
)

// Curve is one of the curves of this package. Get it from [P256r1], [P384r1]
// or [P512r1] and compare by pointer.
type Curve struct {
	name    string
	oid     asn1.ObjectIdentifier
	newHash func() hash.Hash // for the nonce, when the caller names none
	c       func() *weierstrass.Curve
}

// Name returns the name RFC 5639 gives the curve, such as "brainpoolP256r1".
func (c *Curve) Name() string { return c.name }

// String returns [Curve.Name].
func (c *Curve) String() string { return c.name }

// OID returns the object identifier of the curve (RFC 5639 4.1).
func (c *Curve) OID() asn1.ObjectIdentifier { return slices.Clone(c.oid) }

// Size is the length in bytes of a scalar and of a coordinate.
func (c *Curve) Size() int { return c.c().Size() }

func oid(last int) asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1, last}
}

// The domain parameters are those of RFC 5639 section 3.
var p256r1 = &Curve{name: "brainpoolP256r1", oid: oid(7), newHash: sha256.New, c: sync.OnceValue(func() *weierstrass.Curve {
	return weierstrass.New(
		"a9fb57dba1eea9bc3e660a909d838d726e3bf623d52620282013481d1f6e5377",
		"7d5a0975fc2c3057eef67530417affe7fb8055c126dc5c6ce94a4b44f330b5d9",
		"26dc5c6ce94a4b44f330b5d9bbd77cbf958416295cf7e1ce6bccdc18ff8c07b6",
		"8bd2aeb9cb7e57cb2c4b482ffc81b7afb9de27e1e3bd23c23a4453bd9ace3262",
		"547ef835c3dac4fd97f8461a14611dc9c27745132ded8e545c1d54c72f046997",
		"a9fb57dba1eea9bc3e660a909d838d718c397aa3b561a6f7901e0e82974856a7")
})}

var p384r1 = &Curve{name: "brainpoolP384r1", oid: oid(11), newHash: sha512.New384, c: sync.OnceValue(func() *weierstrass.Curve {
	return weierstrass.New(
		"8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b412b1da197fb71123acd3a729901d1a71874700133107ec53",
		"7bc382c63d8c150c3c72080ace05afa0c2bea28e4fb22787139165efba91f90f8aa5814a503ad4eb04a8c7dd22ce2826",
		"04a8c7dd22ce28268b39b55416f0447c2fb77de107dcd2a62e880ea53eeb62d57cb4390295dbc9943ab78696fa504c11",
		"1d1c64f068cf45ffa2a63a81b7c13f6b8847a3e77ef14fe3db7fcafe0cbd10e8e826e03436d646aaef87b2e247d4af1e",
		"8abe1d7520f9c2a45cb1eb8e95cfd55262b70b29feec5864e19c054ff99129280e4646217791811142820341263c5315",
		"8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b31f166e6cac0425a7cf3ab6af6b7fc3103b883202e9046565")
})}

var p512r1 = &Curve{name: "brainpoolP512r1", oid: oid(13), newHash: sha512.New, c: sync.OnceValue(func() *weierstrass.Curve {
	return weierstrass.New(
		"aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca703308717d4d9b009bc66842aecda12ae6a380e62881ff2f2d82c68528aa6056583a48f3",
		"7830a3318b603b89e2327145ac234cc594cbdd8d3df91610a83441caea9863bc2ded5d5aa8253aa10a2ef1c98b9ac8b57f1117a72bf2c7b9e7c1ac4d77fc94ca",
		"3df91610a83441caea9863bc2ded5d5aa8253aa10a2ef1c98b9ac8b57f1117a72bf2c7b9e7c1ac4d77fc94cadc083e67984050b75ebae5dd2809bd638016f723",
		"81aee4bdd82ed9645a21322e9c4c6a9385ed9f70b5d916c1b43b62eef4d0098eff3b1f78e2d0d48d50d1687b93b97d5f7c6d5047406a5e688b352209bcb9f822",
		"7dde385d566332ecc0eabfa9cf7822fdf209f70024a57b1aa000c55b881f8111b2dcde494a5f485e5bca4bd88a2763aed1ca2b2fa8f0540678cd1e0f3ad80892",
		"aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca70330870553e5c414ca92619418661197fac10471db1d381085ddaddb58796829ca90069")
})}

// P256r1 returns brainpoolP256r1.
func P256r1() *Curve { return p256r1 }

// P384r1 returns brainpoolP384r1.
func P384r1() *Curve { return p384r1 }

// P512r1 returns brainpoolP512r1.
func P512r1() *Curve { return p512r1 }

var errNoCurve = errs.New(errs.ErrUnsupported, "brainpool: no curve")

// valid reports whether c is one of the three curves, not a zero Curve.
func (c *Curve) valid() bool { return c != nil && c.c != nil }

// PublicKey is a point on a curve, other than the point at infinity. Make one
// with [NewPublicKey].
type PublicKey struct {
	curve *Curve
	point []byte
	p     weierstrass.Point
}

// NewPublicKey reads an uncompressed point, 0x04 followed by both coordinates.
// It returns an error matching onecrypto.ErrFormat for a point that is not on
// the curve, a coordinate that is not below p, the point at infinity and any
// other form.
func NewPublicKey(curve *Curve, point []byte) (*PublicKey, error) {
	if !curve.valid() {
		return nil, errNoCurve
	}
	p, ok := curve.c().Decode(point)
	if !ok {
		return nil, errs.New(errs.ErrFormat, "brainpool: not an uncompressed point of "+curve.name)
	}
	return &PublicKey{curve, bytes.Clone(point), p}, nil
}

// Curve returns the curve of k.
func (k *PublicKey) Curve() *Curve { return k.curve }

// Bytes returns the uncompressed encoding of k.
func (k *PublicKey) Bytes() []byte { return bytes.Clone(k.point) }

// Equal reports whether k and x are the same point of the same curve.
func (k *PublicKey) Equal(x crypto.PublicKey) bool {
	other, ok := x.(*PublicKey)
	return ok && other != nil && k.curve == other.curve && bytes.Equal(k.point, other.point)
}

// PrivateKey is a private key, for signing and for key agreement: it
// implements crypto.Signer and satisfies onecrypto.KeyAgreer. Make one with
// [GenerateKey] or [NewPrivateKey].
type PrivateKey struct {
	pub PublicKey
	d   []byte
}

// String does not show the key, so that printing or logging does not leak it.
func (PrivateKey) String() string { return "Brainpool private key" }

// GoString does the same for %#v.
func (v PrivateKey) GoString() string { return v.String() }

func newPrivateKey(curve *Curve, d []byte) *PrivateKey {
	c := curve.c()
	q := c.BaseMult(d)
	point, _ := c.Encode(&q)
	return &PrivateKey{PublicKey{curve, point, q}, d}
}

// NewPrivateKey reads a private scalar: a big-endian number of Curve.Size
// bytes in [1, n-1], n being the order of the curve. Anything else is an error
// matching onecrypto.ErrFormat.
func NewPrivateKey(curve *Curve, key []byte) (*PrivateKey, error) {
	if !curve.valid() {
		return nil, errNoCurve
	}
	if !curve.c().ValidScalar(key) {
		return nil, errs.New(errs.ErrFormat, "brainpool: private key out of range")
	}
	return newPrivateKey(curve, bytes.Clone(key)), nil
}

// GenerateKey makes a key. A nil random means crypto/rand.Reader, which every
// use outside tests should keep.
func GenerateKey(curve *Curve, random io.Reader) (*PrivateKey, error) {
	if !curve.valid() {
		return nil, errNoCurve
	}
	if random == nil {
		random = rand.Reader
	}
	d := make([]byte, curve.Size())
	// Candidates outside [1, n-1] are drawn again. About one in three is, for
	// these orders; 128 in a row means the source is broken.
	for range 128 {
		if _, err := io.ReadFull(random, d); err != nil {
			return nil, err
		}
		if curve.c().ValidScalar(d) {
			return newPrivateKey(curve, d), nil
		}
	}
	return nil, errs.New(errs.ErrFormat, "brainpool: the random source gives no usable key")
}

// Curve returns the curve of k.
func (k *PrivateKey) Curve() *Curve { return k.pub.curve }

// Bytes returns a copy of the private scalar.
func (k *PrivateKey) Bytes() []byte { return bytes.Clone(k.d) }

// PublicKey returns the public key of k.
func (k *PrivateKey) PublicKey() *PublicKey {
	p := k.pub
	return &p
}

// Public returns the public key of k, as a [*PublicKey].
func (k *PrivateKey) Public() crypto.PublicKey { return k.PublicKey() }

// Equal reports whether k and x are the same key, comparing in constant time.
func (k *PrivateKey) Equal(x crypto.PrivateKey) bool {
	other, ok := x.(*PrivateKey)
	return ok && other != nil && k.pub.curve == other.pub.curve && subtle.ConstantTimeCompare(k.d, other.d) == 1
}

// ECDH returns the x-coordinate of the product of k and remote, Curve.Size
// bytes. It is not a key: derive one from it with a KDF.
func (k *PrivateKey) ECDH(remote *PublicKey) ([]byte, error) {
	if remote == nil || remote.curve != k.pub.curve || !k.pub.curve.valid() {
		return nil, errs.New(errs.ErrWrongKey, "brainpool: the public key is not on the curve of the private key")
	}
	s, ok := k.pub.curve.c().SharedX(&remote.p, k.d)
	if !ok {
		return nil, errs.New(errs.ErrFormat, "brainpool: the shared point is at infinity")
	}
	return s, nil
}

func init() {
	keyapi.SharedPoint = func(priv keyapi.KeyAgreer, point []byte) ([]byte, error) {
		k, ok := priv.(*PrivateKey)
		if !ok || !k.pub.curve.valid() {
			return nil, errs.New(errs.ErrUnsupported, "brainpool: not a Brainpool private key")
		}
		remote, err := NewPublicKey(k.pub.curve, point)
		if err != nil {
			return nil, err
		}
		s, ok := k.pub.curve.c().SharedPoint(&remote.p, k.d)
		if !ok {
			return nil, errs.New(errs.ErrFormat, "brainpool: the shared point is at infinity")
		}
		return s, nil
	}
}

// SharedSecret is [PrivateKey.ECDH] with the sender's public key as an
// uncompressed point.
func (k *PrivateKey) SharedSecret(fromSender []byte) ([]byte, error) {
	remote, err := NewPublicKey(k.pub.curve, fromSender)
	if err != nil {
		return nil, err
	}
	return k.ECDH(remote)
}

// sign returns r and s for digest.
func (k *PrivateKey) sign(random io.Reader, digest []byte, opts crypto.SignerOpts) (r, s []byte, err error) {
	if !k.pub.curve.valid() {
		return nil, nil, errNoCurve
	}
	newHash := k.pub.curve.newHash
	var named crypto.Hash
	if opts != nil {
		named = opts.HashFunc()
	}
	if named != 0 && named.Available() {
		newHash = named.New
	}
	var extra []byte
	if random == nil {
		// RFC 6979 is defined for the hash that made the digest.
		if named == 0 || !named.Available() || len(digest) != named.Size() {
			return nil, nil, errs.New(errs.ErrUnsupported, "brainpool: deterministic signing needs the hash that made the digest")
		}
	} else {
		extra = make([]byte, 32)
		if _, err := io.ReadFull(random, extra); err != nil {
			return nil, nil, err
		}
	}
	if len(digest) == 0 {
		return nil, nil, errs.New(errs.ErrFormat, "brainpool: empty digest")
	}
	r, s = k.pub.curve.c().Sign(k.d, digest, newHash, extra)
	return r, s, nil
}

// Sign signs a digest and returns the signature in ASN.1 DER, as
// crypto/ecdsa does. opts.HashFunc should name the hash that made the digest.
// A nil random gives the deterministic signature of RFC 6979, which requires
// it; otherwise 32 bytes of random, which should be crypto/rand.Reader, are
// added to the derivation of the nonce. A digest longer than the order of the
// curve is cut to its length.
func (k *PrivateKey) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	r, s, err := k.sign(random, digest, opts)
	if err != nil {
		return nil, err
	}
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		for _, v := range [][]byte{r, s} {
			v = bytes.TrimLeft(v, "\x00")
			if v[0]&0x80 != 0 {
				v = append([]byte{0}, v...)
			}
			b.Primitive(der.ClassUniversal, der.TagInteger, v)
		}
	})
	return b.Bytes()
}

// SignASN1 signs a digest with priv and returns the signature in ASN.1 DER. A
// nil random means crypto/rand.Reader; for a deterministic signature use
// [PrivateKey.Sign].
func SignASN1(random io.Reader, priv *PrivateKey, digest []byte) ([]byte, error) {
	if priv == nil {
		return nil, errs.New(errs.ErrWrongKey, "brainpool: no private key")
	}
	if random == nil {
		random = rand.Reader
	}
	return priv.Sign(random, digest, nil)
}

// Verify reports whether r and s, big-endian numbers, are a signature of
// digest by pub. Leading zeros are allowed; values outside [1, n-1] are not.
func Verify(pub *PublicKey, digest, r, s []byte) bool {
	if pub == nil || !pub.curve.valid() || len(digest) == 0 {
		return false
	}
	return pub.curve.c().Verify(&pub.p, digest, r, s)
}

// VerifyASN1 reports whether signature, a DER SEQUENCE of the INTEGERs r and s
// (RFC 3279 2.2.3), is a signature of digest by pub. Other encodings are
// refused.
func VerifyASN1(pub *PublicKey, digest, signature []byte) bool {
	// Two integers of 65 octets and their headers.
	if len(signature) > 141 {
		return false
	}
	e, err := der.Options{DER: true, MaxDepth: 2, MaxElements: 2}.Decode(signature)
	if err != nil || e.Class != der.ClassUniversal || e.Tag != der.TagSequence {
		return false
	}
	f, err := e.Children()
	if err != nil || len(f) != 2 {
		return false
	}
	for _, v := range f {
		// Negative numbers are refused; DER has already refused padding.
		if !v.IsUniversal(der.TagInteger) || v.Constructed || len(v.Content) == 0 || v.Content[0]&0x80 != 0 {
			return false
		}
	}
	return Verify(pub, digest, f[0].Content, f[1].Content)
}
