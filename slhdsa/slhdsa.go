// Package slhdsa implements SLH-DSA, the stateless hash-based signature scheme
// of FIPS 205, in all twelve parameter sets.
//
// Keys are [PrivateKey] and [PublicKey] values; a private key is a
// [crypto.Signer]. Signing is hedged with fresh randomness unless [Options]
// asks for the deterministic variant.
//
// The "s" sets make small signatures slowly and the "f" sets large signatures
// quickly. This implementation is pure Go and has not been validated under
// FIPS 140.
package slhdsa

import (
	"bytes"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"hash"
	"io"
	"strconv"

	"recursiveai.org/go/onecrypto/internal/errs"
)

// ParameterSet is one of the twelve parameter sets of FIPS 205 Table 2. The
// zero value is not a parameter set.
type ParameterSet uint8

// The parameter sets.
const (
	SHA2_128s ParameterSet = iota + 1
	SHAKE_128s
	SHA2_128f
	SHAKE_128f
	SHA2_192s
	SHAKE_192s
	SHA2_192f
	SHAKE_192f
	SHA2_256s
	SHAKE_256s
	SHA2_256f
	SHAKE_256f
)

var sets = func() (s [13]params) {
	sizes := []params{
		{name: "128s", n: 16, h: 63, d: 7, hp: 9, a: 12, k: 14, m: 30},
		{name: "128f", n: 16, h: 66, d: 22, hp: 3, a: 6, k: 33, m: 34},
		{name: "192s", n: 24, h: 63, d: 7, hp: 9, a: 14, k: 17, m: 39},
		{name: "192f", n: 24, h: 66, d: 22, hp: 3, a: 8, k: 33, m: 42},
		{name: "256s", n: 32, h: 64, d: 8, hp: 8, a: 14, k: 22, m: 47},
		{name: "256f", n: 32, h: 68, d: 17, hp: 4, a: 9, k: 35, m: 49},
	}
	for i, p := range sizes {
		sha, shake := p, p
		sha.name = "SLH-DSA-SHA2-" + p.name
		shake.name, shake.shake = "SLH-DSA-SHAKE-"+p.name, true
		s[1+2*i], s[2+2*i] = sha, shake
	}
	return s
}()

func (s ParameterSet) params() *params {
	if s < SHA2_128s || s > SHAKE_256f {
		return nil
	}
	return &sets[s]
}

// String returns the FIPS 205 name, for example "SLH-DSA-SHA2-128s".
func (s ParameterSet) String() string {
	if p := s.params(); p != nil {
		return p.name
	}
	return "ParameterSet(" + strconv.Itoa(int(s)) + ")"
}

// SeedSize returns the length of the seed of [NewPrivateKey]: SK.seed, SK.prf
// and PK.seed, 3n bytes. It is 0 for a value that is not a parameter set.
func (s ParameterSet) SeedSize() int { return s.size(3) }

// PublicKeySize returns the length of an encoded public key, or 0.
func (s ParameterSet) PublicKeySize() int { return s.size(2) }

// PrivateKeySize returns the length of an encoded private key, or 0.
func (s ParameterSet) PrivateKeySize() int { return s.size(4) }

// SignatureSize returns the length of a signature, or 0.
func (s ParameterSet) SignatureSize() int {
	if p := s.params(); p != nil {
		return p.sigSize()
	}
	return 0
}

func (s ParameterSet) size(factor int) int {
	if p := s.params(); p != nil {
		return factor * p.n
	}
	return 0
}

// PreHash is the hash function of HashSLH-DSA (FIPS 205 section 10.2.2). The
// zero value is pure SLH-DSA, which signs the message itself.
//
// FIPS 205 requires a pre-hash function whose strength matches the parameter
// set, at least 8n bits against collisions; choosing one is the caller's job.
type PreHash uint8

// The pre-hash functions. SHAKE128 has a digest of 32 bytes and SHAKE256 one
// of 64.
const (
	Pure PreHash = iota
	PreHashSHA224
	PreHashSHA256
	PreHashSHA384
	PreHashSHA512
	PreHashSHA512_224
	PreHashSHA512_256
	PreHashSHA3_224
	PreHashSHA3_256
	PreHashSHA3_384
	PreHashSHA3_512
	PreHashSHAKE128
	PreHashSHAKE256
)

// preHashes holds, by PreHash, the last byte of the hash function's object
// identifier under 2.16.840.1.101.3.4.2, its digest size and its crypto.Hash.
var preHashes = [...]struct {
	oid  byte
	size int
	hash crypto.Hash
}{
	PreHashSHA224:     {4, 28, crypto.SHA224},
	PreHashSHA256:     {1, 32, crypto.SHA256},
	PreHashSHA384:     {2, 48, crypto.SHA384},
	PreHashSHA512:     {3, 64, crypto.SHA512},
	PreHashSHA512_224: {5, 28, crypto.SHA512_224},
	PreHashSHA512_256: {6, 32, crypto.SHA512_256},
	PreHashSHA3_224:   {7, 28, crypto.SHA3_224},
	PreHashSHA3_256:   {8, 32, crypto.SHA3_256},
	PreHashSHA3_384:   {9, 48, crypto.SHA3_384},
	PreHashSHA3_512:   {10, 64, crypto.SHA3_512},
	PreHashSHAKE128:   {11, 32, 0},
	PreHashSHAKE256:   {12, 64, 0},
}

// Sum returns the digest of message under h, which is what [PrivateKey.Sign]
// and [Verify] take when Options.PreHash is h. For Pure it returns nil.
func (h PreHash) Sum(message []byte) []byte {
	var d hash.Hash
	switch h {
	case PreHashSHA224:
		d = sha256.New224()
	case PreHashSHA256:
		d = sha256.New()
	case PreHashSHA384:
		d = sha512.New384()
	case PreHashSHA512:
		d = sha512.New()
	case PreHashSHA512_224:
		d = sha512.New512_224()
	case PreHashSHA512_256:
		d = sha512.New512_256()
	case PreHashSHA3_224:
		d = sha3.New224()
	case PreHashSHA3_256:
		d = sha3.New256()
	case PreHashSHA3_384:
		d = sha3.New384()
	case PreHashSHA3_512:
		d = sha3.New512()
	case PreHashSHAKE128:
		return sha3.SumSHAKE128(message, 32)
	case PreHashSHAKE256:
		return sha3.SumSHAKE256(message, 64)
	default:
		return nil
	}
	d.Write(message)
	return d.Sum(nil)
}

// MaxContextSize is the longest context.
const MaxContextSize = 255

// Options selects a variant of SLH-DSA. The zero value, like nil, is pure
// SLH-DSA with an empty context, hedged.
type Options struct {
	// Context separates the signatures of one protocol from another's. It is
	// at most MaxContextSize bytes.
	Context string
	// PreHash selects HashSLH-DSA. The message is then its digest under this
	// function (see [PreHash.Sum]).
	PreHash PreHash
	// Deterministic signs without fresh randomness, so the same key and
	// message give the same signature. Hedged signing, the default, resists
	// fault attacks better. Verification ignores it.
	Deterministic bool
}

// HashFunc returns the crypto.Hash of PreHash, or 0 for pure signing and the
// SHAKE functions.
func (o *Options) HashFunc() crypto.Hash {
	if o == nil || int(o.PreHash) >= len(preHashes) {
		return 0
	}
	return preHashes[o.PreHash].hash
}

// options reads opts. A crypto.Hash other than zero means the message is that
// hash's digest.
func options(opts crypto.SignerOpts) (Options, error) {
	switch opts := opts.(type) {
	case nil:
		return Options{}, nil
	case *Options:
		if opts == nil {
			return Options{}, nil
		}
		return *opts, nil
	}
	h, ok := opts.(crypto.Hash)
	if !ok {
		// Accepting other options would silently drop a context they carry.
		return Options{}, errs.New(errs.ErrUnsupported, "slhdsa: the options must be nil, a crypto.Hash or *Options")
	}
	if h == 0 {
		return Options{}, nil
	}
	for i, p := range preHashes {
		if p.hash == h {
			return Options{PreHash: PreHash(i)}, nil
		}
	}
	return Options{}, errs.New(errs.ErrUnsupported, "slhdsa: unsupported pre-hash function")
}

// prefix returns what precedes the message in M' (FIPS 205 Algorithms 22 to
// 25).
func prefix(message []byte, o Options) ([]byte, error) {
	if len(o.Context) > MaxContextSize {
		return nil, errs.New(errs.ErrFormat, "slhdsa: context too long")
	}
	if int(o.PreHash) >= len(preHashes) {
		return nil, errs.New(errs.ErrUnsupported, "slhdsa: unsupported pre-hash function")
	}
	p := append([]byte{0, byte(len(o.Context))}, o.Context...)
	if o.PreHash == Pure {
		return p, nil
	}
	h := preHashes[o.PreHash]
	if len(message) != h.size {
		return nil, errs.New(errs.ErrFormat, "slhdsa: the message is not a digest of the pre-hash function")
	}
	p[0] = 1
	return append(p, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, h.oid), nil
}

// hmsg is H_msg of section 11: it returns the m-byte digest that picks the
// leaf and the FORS indices.
func (p *params) hmsg(r, pk, prefix, message []byte) []byte {
	if p.shake {
		x := sha3.NewSHAKE256()
		x.Write(r)
		x.Write(pk)
		x.Write(prefix)
		x.Write(message)
		out := make([]byte, p.m)
		x.Read(out)
		return out
	}
	inner := p.sha2()
	inner.Write(r)
	inner.Write(pk)
	inner.Write(prefix)
	inner.Write(message)
	// MGF1 (RFC 8017 appendix B.2.1) over R || PK.seed || inner digest.
	seed := inner.Sum(append(append([]byte{}, r...), pk[:p.n]...))
	var out []byte
	for i := uint32(0); len(out) < p.m; i++ {
		h := p.sha2()
		h.Write(seed)
		h.Write(binary.BigEndian.AppendUint32(nil, i))
		out = h.Sum(out)
	}
	return out[:p.m]
}

func (p *params) sha2() hash.Hash {
	if p.n == 16 {
		return sha256.New()
	}
	return sha512.New()
}

// prfMsg is PRF_msg of section 11, the randomizer R.
func (p *params) prfMsg(skPRF, optRand, prefix, message []byte) []byte {
	if p.shake {
		x := sha3.NewSHAKE256()
		x.Write(skPRF)
		x.Write(optRand)
		x.Write(prefix)
		x.Write(message)
		out := make([]byte, p.n)
		x.Read(out)
		return out
	}
	mac := hmac.New(p.sha2, skPRF)
	mac.Write(optRand)
	mac.Write(prefix)
	mac.Write(message)
	return mac.Sum(nil)[:p.n]
}

// split cuts the message digest into the FORS message, the tree and the leaf
// (Algorithm 19, lines 6 to 10).
func (p *params) split(digest []byte) (md []byte, tree uint64, leaf uint32) {
	mdLen := (p.k*p.a + 7) / 8
	treeBits := p.h - p.hp
	treeLen := (treeBits + 7) / 8
	leafLen := (p.hp + 7) / 8
	for _, b := range digest[mdLen : mdLen+treeLen] {
		tree = tree<<8 | uint64(b)
	}
	for _, b := range digest[mdLen+treeLen : mdLen+treeLen+leafLen] {
		leaf = leaf<<8 | uint32(b)
	}
	// treeBits is at most 64, and a shift by 64 gives 0, so the mask is all ones.
	tree &= uint64(1)<<treeBits - 1
	leaf &= 1<<p.hp - 1
	return digest[:mdLen], tree, leaf
}

// PublicKey is an SLH-DSA public key: PK.seed and PK.root.
type PublicKey struct {
	set ParameterSet
	b   []byte
}

// NewPublicKey decodes a public key of 2n bytes. Every string of that length
// is a key.
func NewPublicKey(set ParameterSet, encoded []byte) (*PublicKey, error) {
	if set.params() == nil {
		return nil, errs.New(errs.ErrUnsupported, "slhdsa: unknown parameter set")
	}
	if len(encoded) != set.PublicKeySize() {
		return nil, errs.New(errs.ErrFormat, "slhdsa: wrong public key length")
	}
	return &PublicKey{set, bytes.Clone(encoded)}, nil
}

// ParameterSet returns the parameter set of the key.
func (pk *PublicKey) ParameterSet() ParameterSet { return pk.set }

// Bytes returns the encoded key.
func (pk *PublicKey) Bytes() []byte { return bytes.Clone(pk.b) }

// Equal reports whether pk and x are the same key.
func (pk *PublicKey) Equal(x crypto.PublicKey) bool {
	o, ok := x.(*PublicKey)
	return ok && o != nil && o.set == pk.set && bytes.Equal(o.b, pk.b)
}

// PrivateKey is an SLH-DSA private key. It implements [crypto.Signer] and is
// safe for concurrent use. Its formatting methods do not reveal the secret.
type PrivateKey struct {
	set ParameterSet
	b   []byte // SK.seed || SK.prf || PK.seed || PK.root
}

// GenerateKey makes a key from random, or from crypto/rand if random is nil.
// Passing a reader is meant for tests.
func GenerateKey(random io.Reader, set ParameterSet) (*PrivateKey, error) {
	if set.params() == nil {
		return nil, errs.New(errs.ErrUnsupported, "slhdsa: unknown parameter set")
	}
	if random == nil {
		random = rand.Reader
	}
	seed := make([]byte, set.SeedSize())
	if _, err := io.ReadFull(random, seed); err != nil {
		return nil, err
	}
	return NewPrivateKey(set, seed)
}

// NewPrivateKey derives a key from a seed of 3n bytes, SK.seed || SK.prf ||
// PK.seed (FIPS 205 Algorithm 18). The seed must be secret and uniformly
// random. It computes the top tree, which takes a moment for the "s" sets.
func NewPrivateKey(set ParameterSet, seed []byte) (*PrivateKey, error) {
	p := set.params()
	if p == nil {
		return nil, errs.New(errs.ErrUnsupported, "slhdsa: unknown parameter set")
	}
	if len(seed) != 3*p.n {
		return nil, errs.New(errs.ErrFormat, "slhdsa: wrong seed length")
	}
	b := make([]byte, 3*p.n, 4*p.n)
	copy(b, seed)
	root := newHasher(p, b[2*p.n:3*p.n], b[:p.n]).root()
	return &PrivateKey{set, append(b, root...)}, nil
}

// ParsePrivateKey decodes a private key of 4n bytes. It recomputes PK.root and
// refuses a key whose root does not match its seeds.
func ParsePrivateKey(set ParameterSet, encoded []byte) (*PrivateKey, error) {
	if set.params() == nil {
		return nil, errs.New(errs.ErrUnsupported, "slhdsa: unknown parameter set")
	}
	if len(encoded) != set.PrivateKeySize() {
		return nil, errs.New(errs.ErrFormat, "slhdsa: wrong private key length")
	}
	k, err := NewPrivateKey(set, encoded[:set.SeedSize()])
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(k.b, encoded) != 1 {
		return nil, errs.New(errs.ErrFormat, "slhdsa: private key is inconsistent")
	}
	return k, nil
}

// ParameterSet returns the parameter set of the key.
func (k *PrivateKey) ParameterSet() ParameterSet { return k.set }

// Bytes returns the encoded private key, which is secret.
func (k *PrivateKey) Bytes() []byte { return bytes.Clone(k.b) }

// Seed returns the seed of [NewPrivateKey], which is secret.
func (k *PrivateKey) Seed() []byte { return bytes.Clone(k.b[:k.set.SeedSize()]) }

// PublicKey returns the public half of the key.
func (k *PrivateKey) PublicKey() *PublicKey {
	return &PublicKey{k.set, bytes.Clone(k.b[2*k.set.params().n:])}
}

// Public returns the [*PublicKey], as [crypto.Signer] requires.
func (k *PrivateKey) Public() crypto.PublicKey { return k.PublicKey() }

// Equal reports whether k and x are the same key, comparing the secrets in
// constant time.
func (k *PrivateKey) Equal(x crypto.PrivateKey) bool {
	o, ok := x.(*PrivateKey)
	return ok && o != nil && o.set == k.set && subtle.ConstantTimeCompare(o.b, k.b) == 1
}

// String names the key without revealing it.
func (k PrivateKey) String() string { return k.set.String() + " private key" }

// GoString is like String.
func (k PrivateKey) GoString() string { return k.String() }

// Sign signs message. opts may be nil or crypto.Hash(0) for pure SLH-DSA, a
// crypto.Hash for HashSLH-DSA over that hash's digest, or an [*Options]. The
// options of another package are refused rather than losing their context.
//
// Unless Options.Deterministic is set, n bytes of randomness are read from
// random, or from crypto/rand if random is nil.
func (k *PrivateKey) Sign(random io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	o, err := options(opts)
	if err != nil {
		return nil, err
	}
	pre, err := prefix(message, o)
	if err != nil {
		return nil, err
	}
	p := k.set.params()
	n := p.n
	skSeed, skPRF, pk := k.b[:n], k.b[n:2*n], k.b[2*n:]
	pkSeed := pk[:n]
	optRand := pkSeed
	if !o.Deterministic {
		if random == nil {
			random = rand.Reader
		}
		optRand = make([]byte, n)
		if _, err := io.ReadFull(random, optRand); err != nil {
			return nil, err
		}
	}
	r := p.prfMsg(skPRF, optRand, pre, message)
	md, tree, leaf := p.split(p.hmsg(r, pk, pre, message))

	h := newHasher(p, pkSeed, skSeed)
	sig := append(make([]byte, 0, p.sigSize()), r...)
	var adrs address
	adrs.setTree(tree)
	adrs.setType(forsTree)
	adrs.setKeyPair(leaf)
	sig = h.forsSign(sig, md, &adrs)
	forsKey := h.forsPKFromSig(sig[n:], md, &adrs)
	return h.htSign(sig, forsKey, tree, leaf), nil
}

// Verify checks a signature of message by pk. opts is as for [PrivateKey.Sign];
// Deterministic is ignored. A signature that does not match gives an error
// matching onecrypto.ErrTampered.
func Verify(pk *PublicKey, message, signature []byte, opts *Options) error {
	if pk == nil || pk.set.params() == nil {
		return errs.New(errs.ErrWrongKey, "slhdsa: no public key")
	}
	var o Options
	if opts != nil {
		o = *opts
	}
	pre, err := prefix(message, o)
	if err != nil {
		return err
	}
	p := pk.set.params()
	n := p.n
	if len(signature) != p.sigSize() {
		return errs.New(errs.ErrTampered, "slhdsa: signature has the wrong length")
	}
	r := signature[:n]
	fors := signature[n : n*(1+p.k*(1+p.a))]
	ht := signature[n+len(fors):]
	md, tree, leaf := p.split(p.hmsg(r, pk.b, pre, message))

	h := newHasher(p, pk.b[:n], nil)
	var adrs address
	adrs.setTree(tree)
	adrs.setType(forsTree)
	adrs.setKeyPair(leaf)
	forsKey := h.forsPKFromSig(fors, md, &adrs)
	if !bytes.Equal(h.htVerify(forsKey, ht, tree, leaf), pk.b[n:]) {
		return errs.New(errs.ErrTampered, "slhdsa: signature does not verify")
	}
	return nil
}
