// Package mldsa implements the ML-DSA signature scheme of FIPS 204 for all
// three parameter sets, shaped like the standard library's crypto packages.
//
// [PrivateKey] implements crypto.Signer. Signatures are hedged by default: they
// mix fresh randomness with the key, so two signatures of one message differ.
// [Options] selects the deterministic variant, a context string, HashML-DSA
// (the pre-hash form) or signing of an externally computed mu.
//
// Key generation and signing run in constant time with respect to the private
// key, apart from the rejection sampling and rejection loop that FIPS 204
// allows to vary. Verification handles public values only and does not.
//
// This code is not part of the Go Cryptographic Module and has not had an
// independent security audit.
package mldsa

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"io"

	"recursiveai.org/go/onecrypto/internal/errs"
)

const (
	// SeedSize is the size of a private key seed.
	SeedSize = 32
	// MuSize is the size of the message representative mu.
	MuSize = 64
	// RandomnessSize is the number of random bytes a hedged signature uses.
	RandomnessSize = 32
	// MaxContextSize is the longest context.
	MaxContextSize = 255
)

// Parameters is one of the parameter sets. Obtain it from [MLDSA44], [MLDSA65]
// or [MLDSA87]; the zero value is not usable.
type Parameters struct {
	name           string
	k, l, eta, tau int
	lambda         int
	omega          int
	gamma1         uint32
	gamma1Width    uint // bits of a coefficient of z
	etaWidth       uint // bits of a coefficient of s1 and s2
	w1Width        uint
	round          rounding
}

var (
	mldsa44 = &Parameters{"ML-DSA-44", 4, 4, 2, 39, 128, 80, 1 << 17, 18, 3, 6, newRounding(44)}
	mldsa65 = &Parameters{"ML-DSA-65", 6, 5, 4, 49, 192, 55, 1 << 19, 20, 4, 4, newRounding(16)}
	mldsa87 = &Parameters{"ML-DSA-87", 8, 7, 2, 60, 256, 75, 1 << 19, 20, 3, 4, newRounding(16)}
)

// MLDSA44 returns the ML-DSA-44 parameter set (security category 2).
func MLDSA44() *Parameters { return mldsa44 }

// MLDSA65 returns the ML-DSA-65 parameter set (security category 3).
func MLDSA65() *Parameters { return mldsa65 }

// MLDSA87 returns the ML-DSA-87 parameter set (security category 5).
func MLDSA87() *Parameters { return mldsa87 }

// String returns the name FIPS 204 gives the set, such as "ML-DSA-65".
func (p *Parameters) String() string { return p.name }

// PublicKeySize is the length of an encoded public key.
func (p *Parameters) PublicKeySize() int { return 32 + 320*p.k }

// ExpandedKeySize is the length of the expanded private key encoding.
func (p *Parameters) ExpandedKeySize() int {
	return 128 + 32*(int(p.etaWidth)*(p.l+p.k)+d*p.k)
}

// SignatureSize is the length of a signature.
func (p *Parameters) SignatureSize() int {
	return p.lambda/4 + 32*int(p.gamma1Width)*p.l + p.omega + p.k
}

func (p *Parameters) beta() uint32 { return uint32(p.tau * p.eta) }

func (p *Parameters) check() error {
	if p == nil || p.name == "" {
		return errs.New(errs.ErrUnsupported, "mldsa: no parameter set")
	}
	return nil
}

var (
	errPublicKey  = errs.New(errs.ErrFormat, "mldsa: wrong public key length")
	errPrivateKey = errs.New(errs.ErrFormat, "mldsa: invalid private key")
	errMismatch   = errs.New(errs.ErrFormat, "mldsa: the seed and the expanded key do not match")
	errVerify     = errs.New(errs.ErrTampered, "mldsa: verification failed")
)

// PublicKey is an ML-DSA public key. It is safe for concurrent use.
type PublicKey struct {
	params *Parameters
	enc    []byte
	tr     [64]byte // H(enc)
	a      []poly   // the matrix, row by row
	t1     []poly   // NTT(t1 * 2^d)
}

// NewPublicKey parses an encoded public key. Every string of the right length
// is a public key.
func NewPublicKey(params *Parameters, encoding []byte) (*PublicKey, error) {
	if err := params.check(); err != nil {
		return nil, err
	}
	if len(encoding) != params.PublicKeySize() {
		return nil, errPublicKey
	}
	t1 := make([]poly, params.k)
	for i := range t1 {
		unpack(&t1[i], encoding[32+320*i:], 10)
	}
	return newPublicKey(params, bytes.Clone(encoding), expandA(encoding[:32], params.k, params.l), t1), nil
}

// newPublicKey finishes a public key; it takes over its arguments.
func newPublicKey(p *Parameters, enc []byte, a, t1 []poly) *PublicKey {
	pk := &PublicKey{params: p, enc: enc, a: a, t1: t1}
	for i := range t1 {
		for j := range t1[i] {
			t1[i][j] <<= d // below q: t1 has 10 bits
		}
		t1[i].ntt()
	}
	x := sha3.NewSHAKE256()
	x.Write(enc)
	x.Read(pk.tr[:])
	return pk
}

// Parameters returns the parameter set of the key.
func (pk *PublicKey) Parameters() *Parameters { return pk.params }

// Bytes returns the encoding of the key.
func (pk *PublicKey) Bytes() []byte { return bytes.Clone(pk.enc) }

// Equal reports whether pk and x are the same key.
func (pk *PublicKey) Equal(x crypto.PublicKey) bool {
	o, ok := x.(*PublicKey)
	return ok && o != nil && pk.params == o.params && bytes.Equal(pk.enc, o.enc)
}

// PrivateKey is an ML-DSA private key. It implements crypto.Signer and is safe
// for concurrent use.
type PrivateKey struct {
	pub        *PublicKey
	seed       []byte // nil for a key imported in expanded form
	enc        []byte // the expanded encoding
	s1, s2, t0 []poly // in the NTT domain
}

// String does not show the key, so that printing or logging does not leak it.
func (PrivateKey) String() string { return "ML-DSA private key" }

// GoString does the same for %#v.
func (v PrivateKey) GoString() string { return v.String() }

// GenerateKey makes a new key from crypto/rand.
func GenerateKey(params *Parameters) (*PrivateKey, error) {
	var seed [SeedSize]byte
	rand.Read(seed[:])
	return NewPrivateKey(params, seed[:])
}

// NewPrivateKey returns the key of a 32-byte seed, the form FIPS 204
// recommends for storage (ML-DSA.KeyGen_internal).
func NewPrivateKey(params *Parameters, seed []byte) (*PrivateKey, error) {
	if err := params.check(); err != nil {
		return nil, err
	}
	if len(seed) != SeedSize {
		return nil, errs.New(errs.ErrFormat, "mldsa: a seed is 32 bytes")
	}
	k, l := params.k, params.l
	var h [128]byte
	x := sha3.NewSHAKE256()
	x.Write(seed)
	x.Write([]byte{byte(k), byte(l)})
	x.Read(h[:])
	rho, rho2, key := h[:32], h[32:96], h[96:]

	s1, s2 := make([]poly, l), make([]poly, k)
	for i := range s1 {
		rejBoundedPoly(&s1[i], rho2, i, params.eta)
	}
	for i := range s2 {
		rejBoundedPoly(&s2[i], rho2, l+i, params.eta)
	}
	a := expandA(rho, k, l)
	enc := make([]byte, 0, params.ExpandedKeySize())
	enc = append(append(enc, rho...), key...)
	enc = append(enc, make([]byte, 64)...) // tr, filled below
	for i := range s1 {
		enc = packSigned(enc, &s1[i], uint32(params.eta), params.etaWidth)
	}
	for i := range s2 {
		enc = packSigned(enc, &s2[i], uint32(params.eta), params.etaWidth)
	}
	for i := range s1 {
		s1[i].ntt()
	}
	t1, t0 := computeT(a, s1, s2)

	pkEnc := append(make([]byte, 0, params.PublicKeySize()), rho...)
	for i := range t1 {
		pkEnc = pack(pkEnc, &t1[i], 10)
	}
	for i := range t0 {
		enc = packSigned(enc, &t0[i], 1<<(d-1), d)
	}
	sk := &PrivateKey{pub: newPublicKey(params, pkEnc, a, t1), seed: bytes.Clone(seed), enc: enc, s1: s1, s2: s2, t0: t0}
	copy(enc[64:128], sk.pub.tr[:])
	sk.transform()
	return sk, nil
}

// computeT sets t = A*s1 + s2 and splits it (FIPS 204 Algorithm 6). s1 is in
// the NTT domain and s2 is not.
func computeT(a, s1, s2 []poly) (t1, t0 []poly) {
	k, l := len(s2), len(s1)
	t1, t0 = make([]poly, k), make([]poly, k)
	for i := range k {
		var sum wide
		for j := range l {
			sum.mulAdd(&a[i*l+j], &s1[j])
		}
		var t poly
		sum.reduce(&t)
		t.inverseNTT()
		t.add(&s2[i])
		for j := range t {
			t1[i][j], t0[i][j] = power2Round(t[j])
		}
	}
	return t1, t0
}

// transform takes s2 and t0 to the NTT domain, where s1 already is.
func (sk *PrivateKey) transform() {
	for _, v := range [][]poly{sk.s2, sk.t0} {
		for i := range v {
			v[i].ntt()
		}
	}
}

// NewPrivateKeyFromExpanded parses the expanded private key encoding of FIPS
// 204. The encoding is redundant, and is refused unless all of it agrees:
// s1 and s2 in range, and t0 and tr as they follow from the rest.
func NewPrivateKeyFromExpanded(params *Parameters, expanded []byte) (*PrivateKey, error) {
	if err := params.check(); err != nil {
		return nil, err
	}
	if len(expanded) != params.ExpandedKeySize() {
		return nil, errPrivateKey
	}
	k, l, width := params.k, params.l, 32*int(params.etaWidth)
	enc := bytes.Clone(expanded)
	s1, s2 := make([]poly, l), make([]poly, k)
	rest := enc[128:]
	var bad uint32
	for _, v := range [][]poly{s1, s2} {
		for i := range v {
			unpackSigned(&v[i], rest, uint32(params.eta), params.etaWidth)
			bad |= reaches(&v[i], uint32(params.eta)+1)
			rest = rest[width:]
		}
	}
	a := expandA(enc[:32], k, l)
	for i := range s1 {
		s1[i].ntt()
	}
	t1, t0 := computeT(a, s1, s2)
	again := make([]byte, 0, len(rest))
	for i := range t0 {
		again = packSigned(again, &t0[i], 1<<(d-1), d)
	}
	pkEnc := append(make([]byte, 0, params.PublicKeySize()), enc[:32]...)
	for i := range t1 {
		pkEnc = pack(pkEnc, &t1[i], 10)
	}
	sk := &PrivateKey{pub: newPublicKey(params, pkEnc, a, t1), enc: enc, s1: s1, s2: s2, t0: t0}
	ok := subtle.ConstantTimeCompare(again, rest) & subtle.ConstantTimeCompare(sk.pub.tr[:], enc[64:128])
	if ok != 1 || bad != 0 {
		return nil, errPrivateKey
	}
	sk.transform()
	return sk, nil
}

// NewPrivateKeyFromBoth is for encodings that carry the seed and the expanded
// key. It refuses them if the expanded key is not the one the seed gives.
func NewPrivateKeyFromBoth(params *Parameters, seed, expanded []byte) (*PrivateKey, error) {
	sk, err := NewPrivateKey(params, seed)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(sk.enc, expanded) != 1 {
		return nil, errMismatch
	}
	return sk, nil
}

// Parameters returns the parameter set of the key.
func (sk *PrivateKey) Parameters() *Parameters { return sk.pub.params }

// PublicKey returns the public key.
func (sk *PrivateKey) PublicKey() *PublicKey { return sk.pub }

// Public returns the public key, a [*PublicKey].
func (sk *PrivateKey) Public() crypto.PublicKey { return sk.pub }

// Seed returns a copy of the seed, or nil if the key was imported in expanded
// form, which does not determine it. The result is secret.
func (sk *PrivateKey) Seed() []byte { return bytes.Clone(sk.seed) }

// Expanded returns the expanded private key encoding. The result is secret.
func (sk *PrivateKey) Expanded() []byte { return bytes.Clone(sk.enc) }

// Equal reports whether sk and x are the same key, comparing in constant time.
func (sk *PrivateKey) Equal(x crypto.PrivateKey) bool {
	o, ok := x.(*PrivateKey)
	return ok && o != nil && sk.pub.params == o.pub.params && subtle.ConstantTimeCompare(sk.enc, o.enc) == 1
}

// Sign signs message with sk. opts may be nil or crypto.Hash(0) for a hedged
// signature of the message with an empty context, or an [*Options]; any other
// hash is refused, so that a digest is never signed as if it were the message,
// and so are the options of another package, whose context would be lost.
// The rand argument is not used: randomness comes from crypto/rand.
func (sk *PrivateKey) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	var o Options
	switch opts := opts.(type) {
	case nil:
	case *Options:
		if opts != nil {
			o = *opts
		}
	case crypto.Hash:
		if opts != 0 {
			return nil, errs.New(errs.ErrUnsupported, "mldsa: the message must not be hashed; use Options.PreHash for HashML-DSA")
		}
	default:
		// Accepting them would silently drop a context they carry.
		return nil, errs.New(errs.ErrUnsupported, "mldsa: the options must be nil, crypto.Hash(0) or *Options")
	}
	mu, err := sk.pub.mu(message, &o)
	if err != nil {
		return nil, err
	}
	var rnd [RandomnessSize]byte
	switch {
	case o.Deterministic:
	case o.Rand != nil:
		if _, err := io.ReadFull(o.Rand, rnd[:]); err != nil {
			return nil, errs.Wrap(errs.ErrFormat, "mldsa: reading randomness", err)
		}
	default:
		rand.Read(rnd[:])
	}
	return sk.signMu(mu, rnd[:])
}

// signMu is ML-DSA.Sign_internal (Algorithm 7) from mu on.
func (sk *PrivateKey) signMu(mu, rnd []byte) ([]byte, error) {
	p := sk.pub.params
	k, l := p.k, p.l
	var seed [64]byte
	x := sha3.NewSHAKE256()
	x.Write(sk.enc[32:64]) // K
	x.Write(rnd)
	x.Write(mu)
	x.Read(seed[:])

	y, yhat, z := make([]poly, l), make([]poly, l), make([]poly, l)
	// r1 holds the high bits of w - c*s2, which the hint compares against.
	w, r1, h := make([]poly, k), make([]poly, k), make([]poly, k)
	ctilde := make([]byte, p.lambda/4)
	w1Bytes := make([]byte, 0, k*32*int(p.w1Width))
	// The chance of this many rejections is negligible; the bound keeps the
	// two-byte counter from repeating.
	for kappa := 0; kappa+l <= 1<<16; kappa += l {
		expandMask(y, seed[:], kappa, p.gamma1, p.gamma1Width)
		copy(yhat, y)
		for i := range yhat {
			yhat[i].ntt()
		}
		w1Bytes = w1Bytes[:0]
		for i := range k {
			var sum wide
			for j := range l {
				sum.mulAdd(&sk.pub.a[i*l+j], &yhat[j])
			}
			sum.reduce(&w[i])
			w[i].inverseNTT()
			var w1 poly
			for j := range n {
				w1[j] = p.round.highBits(w[i][j])
			}
			w1Bytes = pack(w1Bytes, &w1, p.w1Width)
		}
		x.Reset()
		x.Write(mu)
		x.Write(w1Bytes)
		x.Read(ctilde)

		var c, t poly
		sampleInBall(&c, ctilde, p.tau)
		c.ntt()

		var reject uint32
		for i := range z {
			z[i].product(&c, &sk.s1[i])
			z[i].inverseNTT()
			z[i].add(&y[i])
			reject |= reaches(&z[i], p.gamma1-p.beta())
		}
		// The check of z is complete, so a rejected attempt can end here.
		if reject != 0 {
			continue
		}
		for i := range k {
			t.product(&c, &sk.s2[i])
			t.inverseNTT()
			w[i].sub(&t) // w - c*s2
			var low poly
			for j := range n {
				r1[i][j], low[j] = p.round.decompose(w[i][j])
			}
			reject |= reaches(&low, p.gamma2()-p.beta())
		}
		if reject != 0 {
			continue
		}
		var ones uint32
		for i := range k {
			t.product(&c, &sk.t0[i])
			t.inverseNTT()
			reject |= reaches(&t, p.gamma2())
			for j := range n {
				// MakeHint(-c*t0, w - c*s2 + c*t0), Algorithm 39.
				h[i][j] = differ(r1[i][j], p.round.highBits(add(w[i][j], t[j])))
				ones += h[i][j]
			}
		}
		if reject|less(uint32(p.omega), ones) != 0 {
			continue
		}

		sig := append(make([]byte, 0, p.SignatureSize()), ctilde...)
		for i := range z {
			sig = packSigned(sig, &z[i], p.gamma1, p.gamma1Width)
		}
		return packHint(sig, h, p.omega), nil
	}
	return nil, errs.New(errs.ErrLimit, "mldsa: signing did not finish")
}

func (p *Parameters) gamma2() uint32 { return p.round.gamma2 }

// Verify checks a signature of message by pk. A nil opts means an empty context
// and no pre-hash. A signature that does not check returns an error matching
// onecrypto.ErrTampered; a context or digest of the wrong length returns one
// matching onecrypto.ErrFormat.
func Verify(pk *PublicKey, message, signature []byte, opts *Options) error {
	var o Options
	if opts != nil {
		o = *opts
	}
	if pk == nil || pk.params == nil {
		return errs.New(errs.ErrWrongKey, "mldsa: no public key")
	}
	mu, err := pk.mu(message, &o)
	if err != nil {
		return err
	}
	return pk.verifyMu(mu, signature)
}

// verifyMu is ML-DSA.Verify_internal (Algorithm 8) from mu on.
func (pk *PublicKey) verifyMu(mu, sig []byte) error {
	p := pk.params
	k, l := p.k, p.l
	if len(sig) != p.SignatureSize() {
		return errVerify
	}
	ctilde, rest := sig[:p.lambda/4], sig[p.lambda/4:]
	z := make([]poly, l)
	var bad uint32
	for i := range z {
		unpackSigned(&z[i], rest, p.gamma1, p.gamma1Width)
		rest = rest[32*p.gamma1Width:]
		bad |= reaches(&z[i], p.gamma1-p.beta())
		z[i].ntt()
	}
	h := make([]poly, k)
	if !unpackHint(h, rest, p.omega) || bad != 0 {
		return errVerify
	}
	var c poly
	sampleInBall(&c, ctilde, p.tau)
	c.ntt()
	for i := range c {
		c[i] = q - c[i] // -c, at most q
	}
	w1Bytes := make([]byte, 0, k*32*int(p.w1Width))
	for i := range k {
		// A*z - c*t1.
		var sum wide
		for j := range l {
			sum.mulAdd(&pk.a[i*l+j], &z[j])
		}
		sum.mulAdd(&c, &pk.t1[i])
		var w poly
		sum.reduce(&w)
		w.inverseNTT()
		for j := range n {
			w[j] = p.round.useHint(h[i][j], w[j])
		}
		w1Bytes = pack(w1Bytes, &w, p.w1Width)
	}
	x := sha3.NewSHAKE256()
	x.Write(mu)
	x.Write(w1Bytes)
	got := make([]byte, len(ctilde))
	x.Read(got)
	if !bytes.Equal(got, ctilde) {
		return errVerify
	}
	return nil
}
