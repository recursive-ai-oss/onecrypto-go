// Package policy decides which algorithms and key sizes are acceptable, by use
// and by time, and holds the resource limits applied to untrusted input.
//
// Start from [Standard], [Strict] or [CNSA2] and change the fields you need.
// Every function that takes a *Policy treats nil as Standard.
//
//	p := policy.Standard()
//	p.MinRSABits = 3072
package policy

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rsa"
	"maps"
	"strconv"
	"time"

	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/composite"
	"recursiveai.org/go/onecrypto/ed448"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/lms"
	"recursiveai.org/go/onecrypto/mldsa"
	ourmlkem "recursiveai.org/go/onecrypto/mlkem"
	"recursiveai.org/go/onecrypto/slhdsa"
	"recursiveai.org/go/onecrypto/x448"
	"recursiveai.org/go/onecrypto/xmss"
)

// Algorithm names a hash, a key type or a cipher.
type Algorithm string

// Hashes.
const (
	MD5      Algorithm = "MD5"
	SHA1     Algorithm = "SHA-1"
	SHA224   Algorithm = "SHA-224"
	SHA256   Algorithm = "SHA-256"
	SHA384   Algorithm = "SHA-384"
	SHA512   Algorithm = "SHA-512"
	SHA3_256 Algorithm = "SHA3-256"
	SHA3_384 Algorithm = "SHA3-384"
	SHA3_512 Algorithm = "SHA3-512"
	SHAKE256 Algorithm = "SHAKE256"
	SHAKE128 Algorithm = "SHAKE128"
)

// Brainpool key types (RFC 5639).
const (
	BrainpoolP256r1 Algorithm = "brainpoolP256r1"
	BrainpoolP384r1 Algorithm = "brainpoolP384r1"
	BrainpoolP512r1 Algorithm = "brainpoolP512r1"
)

// The smaller post-quantum sets (FIPS 203, FIPS 204).
const (
	MLKEM512 Algorithm = "ML-KEM-512"
	MLDSA44  Algorithm = "ML-DSA-44"
)

// Key types.
const (
	RSA       Algorithm = "RSA"
	P224      Algorithm = "P-224"
	P256      Algorithm = "P-256"
	P384      Algorithm = "P-384"
	P521      Algorithm = "P-521"
	Ed25519   Algorithm = "Ed25519"
	Ed448     Algorithm = "Ed448"
	X25519    Algorithm = "X25519"
	X448      Algorithm = "X448"
	MLKEM768  Algorithm = "ML-KEM-768"
	MLKEM1024 Algorithm = "ML-KEM-1024"
	MLDSA65   Algorithm = "ML-DSA-65"
	MLDSA87   Algorithm = "ML-DSA-87"
	// DSA is read only.
	DSA Algorithm = "DSA"
)

// RSAOAEPSHA1 is RSAES-OAEP with SHA-1 and MGF1 with SHA-1, judged when such a
// key transport is written. It is apart from [SHA1] because OAEP does not rest
// on collision resistance, yet the form is legacy: [Standard] flags it and
// [Strict] rejects it.
const RSAOAEPSHA1 Algorithm = "RSAES-OAEP-SHA-1"

// RSAPKCS1v15 is RSAES-PKCS1-v1_5 key transport, judged when it is written.
// Its padding is the one of Bleichenbacher's attack on the recipient:
// [Standard] flags it and [Strict] rejects it. Reading it is controlled by
// the decryption options of each format, not by this rule.
const RSAPKCS1v15 Algorithm = "RSAES-PKCS1-v1_5"

// Hash-based signature key types (FIPS 205, RFC 8554 and RFC 8391).
const (
	SLHDSASHA2128s  Algorithm = "SLH-DSA-SHA2-128s"
	SLHDSASHAKE128s Algorithm = "SLH-DSA-SHAKE-128s"
	SLHDSASHA2128f  Algorithm = "SLH-DSA-SHA2-128f"
	SLHDSASHAKE128f Algorithm = "SLH-DSA-SHAKE-128f"
	SLHDSASHA2192s  Algorithm = "SLH-DSA-SHA2-192s"
	SLHDSASHAKE192s Algorithm = "SLH-DSA-SHAKE-192s"
	SLHDSASHA2192f  Algorithm = "SLH-DSA-SHA2-192f"
	SLHDSASHAKE192f Algorithm = "SLH-DSA-SHAKE-192f"
	SLHDSASHA2256s  Algorithm = "SLH-DSA-SHA2-256s"
	SLHDSASHAKE256s Algorithm = "SLH-DSA-SHAKE-256s"
	SLHDSASHA2256f  Algorithm = "SLH-DSA-SHA2-256f"
	SLHDSASHAKE256f Algorithm = "SLH-DSA-SHAKE-256f"
	LMS             Algorithm = "LMS"
	HSS             Algorithm = "HSS"
	XMSS            Algorithm = "XMSS"
	XMSSMT          Algorithm = "XMSS^MT"
)

// Ciphers.
const (
	AES128CBC        Algorithm = "AES-128-CBC"
	AES192CBC        Algorithm = "AES-192-CBC"
	AES256CBC        Algorithm = "AES-256-CBC"
	AES128GCM        Algorithm = "AES-128-GCM"
	AES192GCM        Algorithm = "AES-192-GCM"
	AES256GCM        Algorithm = "AES-256-GCM"
	AES128CCM        Algorithm = "AES-128-CCM"
	AES192CCM        Algorithm = "AES-192-CCM"
	AES256CCM        Algorithm = "AES-256-CCM"
	ChaCha20Poly1305 Algorithm = "ChaCha20-Poly1305"
	TripleDESCBC     Algorithm = "3DES-CBC"
	RC2CBC           Algorithm = "RC2-CBC"
)

// Use says what an algorithm is about to be used for. New data (Sign,
// Encrypt) is held to stricter rules than data that already exists (Verify,
// Decrypt).
type Use uint8

// The uses.
const (
	Sign Use = iota + 1
	Verify
	Encrypt
	Decrypt
)

func (u Use) isNew() bool { return u == Sign || u == Encrypt }

// Verdict is the outcome of a check. The zero value is Rejected.
type Verdict uint8

// The verdicts, from worst to best.
const (
	// Rejected means the operation must not proceed.
	Rejected Verdict = iota
	// Flagged means allowed but weak or deprecated: tell the user.
	Flagged
	// Accepted means no objection.
	Accepted
)

// String returns "rejected", "flagged" or "accepted".
func (v Verdict) String() string {
	switch v {
	case Flagged:
		return "flagged"
	case Accepted:
		return "accepted"
	}
	return "rejected"
}

// Decision is the answer to one policy question.
type Decision struct {
	Verdict   Verdict
	Use       Use
	Algorithm Algorithm
	// Reason and Reference explain a verdict other than Accepted.
	Reason    string
	Reference string
}

// Err returns nil unless the decision rejects, and otherwise an *Error.
func (d Decision) Err() error {
	if d.Verdict != Rejected {
		return nil
	}
	return &Error{Decision: d}
}

// Error reports a rejection. It matches onecrypto.ErrPolicy.
type Error struct {
	Decision Decision
}

func (e *Error) Error() string {
	s := "policy: " + string(e.Decision.Algorithm) + " rejected"
	if e.Decision.Reason != "" {
		s += ": " + e.Decision.Reason
	}
	return s
}

// Is reports whether target is the policy category.
func (e *Error) Is(target error) bool { return target == errs.ErrPolicy }

// Rule is what a policy says about one algorithm.
type Rule struct {
	// New applies to Sign and Encrypt, Existing to Verify and Decrypt.
	New, Existing Verdict
	// ExistingRejectedFrom, when set, rejects existing data too from that
	// instant on.
	ExistingRejectedFrom time.Time
	// Reason and Reference are copied into decisions that are not Accepted.
	Reason    string
	Reference string
}

// Policy is a set of acceptance rules and limits. An algorithm with no rule is
// rejected, so the zero value accepts nothing. A Policy must not be changed
// while it is in use.
type Policy struct {
	Rules map[Algorithm]Rule
	// MinRSABits is the smallest RSA modulus for new data.
	MinRSABits int
	// MinRSABitsExisting is the smallest RSA modulus read at all. Keys between
	// it and 2048 bits are flagged.
	MinRSABitsExisting int
	// Limits bounds the work done on untrusted input.
	Limits Limits
}

// Clone returns a copy that can be changed without affecting p.
func (p *Policy) Clone() *Policy {
	if p == nil {
		return Standard()
	}
	c := *p
	c.Rules = maps.Clone(p.Rules)
	return &c
}

var standard = Standard()

// Check judges an algorithm for a use at the instant at. A zero at means the
// present. A nil policy is Standard.
func (p *Policy) Check(alg Algorithm, use Use, at time.Time) Decision {
	if p == nil {
		p = standard
	}
	d := Decision{Use: use, Algorithm: alg}
	r, ok := p.Rules[alg]
	if !ok || use < Sign || use > Decrypt {
		d.Reason = "no rule allows this algorithm"
		return d
	}
	if use.isNew() {
		d.Verdict = r.New
	} else {
		d.Verdict = r.Existing
		if at.IsZero() {
			at = time.Now()
		}
		if !r.ExistingRejectedFrom.IsZero() && !at.Before(r.ExistingRejectedFrom) {
			d.Verdict = Rejected
		}
	}
	if d.Verdict != Accepted {
		d.Reason, d.Reference = r.Reason, r.Reference
	}
	return d
}

// CheckKey judges a public key: its type and, for RSA, its size. It accepts
// the public key types of the standard library and of this module's ed448,
// x448, brainpool, mlkem, mldsa, slhdsa, lms and xmss packages; any other type is
// rejected.
func (p *Policy) CheckKey(pub crypto.PublicKey, use Use, at time.Time) Decision {
	if p == nil {
		p = standard
	}
	alg := KeyAlgorithm(pub)
	d := p.Check(alg, use, at)
	k, ok := pub.(*rsa.PublicKey)
	if !ok || d.Verdict == Rejected {
		return d
	}
	bits := k.N.BitLen()
	limit := p.MinRSABitsExisting
	if use.isNew() {
		limit = p.MinRSABits
	}
	const reference = "NIST SP 800-131A"
	switch maxBits := p.Limits.WithDefaults().MaxRSABits; {
	case bits < limit:
		d.Verdict, d.Reference = Rejected, reference
		d.Reason = "RSA modulus of " + strconv.Itoa(bits) + " bits is below " + strconv.Itoa(limit)
	case bits > maxBits:
		d.Verdict, d.Reference = Rejected, ""
		d.Reason = "RSA modulus exceeds " + strconv.Itoa(maxBits) + " bits"
	case bits < 2048:
		d.Verdict, d.Reference = Flagged, reference
		d.Reason = "RSA modulus below 2048 bits"
	}
	return d
}

// KeyAlgorithm names the type of a public key of the standard library or of
// this module's ed448, x448, brainpool, mlkem, mldsa, slhdsa, lms and xmss
// packages, or returns the empty
// Algorithm for a type it does not know.
func KeyAlgorithm(pub crypto.PublicKey) Algorithm {
	switch k := pub.(type) {
	// The composite keys of package composite go by the names of their drafts.
	case *composite.PublicKey:
		if k != nil {
			return Algorithm(k.Algorithm().String())
		}
	case *composite.EncapsulationKey:
		if k != nil {
			return Algorithm(k.Algorithm().String())
		}
	case *rsa.PublicKey:
		if k != nil && k.N != nil {
			return RSA
		}
	case *ecdsa.PublicKey:
		if k == nil {
			break
		}
		switch k.Curve {
		case elliptic.P224():
			return P224
		case elliptic.P256():
			return P256
		case elliptic.P384():
			return P384
		case elliptic.P521():
			return P521
		}
	case ed25519.PublicKey:
		if len(k) == ed25519.PublicKeySize {
			return Ed25519
		}
	case *ecdh.PublicKey:
		if k == nil {
			break
		}
		switch k.Curve() {
		case ecdh.X25519():
			return X25519
		case ecdh.P256():
			return P256
		case ecdh.P384():
			return P384
		case ecdh.P521():
			return P521
		}
	case ed448.PublicKey:
		if len(k) == ed448.PublicKeySize {
			return Ed448
		}
	case *x448.PublicKey:
		if k != nil {
			return X448
		}
	case *brainpool.PublicKey:
		if k == nil {
			break
		}
		switch k.Curve() {
		case brainpool.P256r1():
			return BrainpoolP256r1
		case brainpool.P384r1():
			return BrainpoolP384r1
		case brainpool.P512r1():
			return BrainpoolP512r1
		}
	case *slhdsa.PublicKey:
		if k != nil {
			return Algorithm(k.ParameterSet().String())
		}
	case lms.PublicKey:
		return LMS
	case lms.HSSPublicKey:
		return HSS
	case xmss.PublicKey:
		return XMSS
	case xmss.MTPublicKey:
		return XMSSMT
	case *mlkem.EncapsulationKey768:
		return MLKEM768
	case *mlkem.EncapsulationKey1024:
		return MLKEM1024
	case *ourmlkem.EncapsulationKey:
		if k == nil {
			break
		}
		switch k.Parameters() {
		case ourmlkem.MLKEM512():
			return MLKEM512
		case ourmlkem.MLKEM768():
			return MLKEM768
		case ourmlkem.MLKEM1024():
			return MLKEM1024
		}
	case *mldsa.PublicKey:
		if k == nil {
			break
		}
		switch k.Parameters() {
		case mldsa.MLDSA44():
			return MLDSA44
		case mldsa.MLDSA65():
			return MLDSA65
		case mldsa.MLDSA87():
			return MLDSA87
		}
	}
	return ""
}

// HashAlgorithm names a crypto.Hash, or returns the empty Algorithm for one
// that no policy covers.
func HashAlgorithm(h crypto.Hash) Algorithm {
	switch h {
	case crypto.MD5:
		return MD5
	case crypto.SHA1:
		return SHA1
	case crypto.SHA224:
		return SHA224
	case crypto.SHA256:
		return SHA256
	case crypto.SHA384:
		return SHA384
	case crypto.SHA512:
		return SHA512
	case crypto.SHA3_256:
		return SHA3_256
	case crypto.SHA3_384:
		return SHA3_384
	case crypto.SHA3_512:
		return SHA3_512
	}
	return ""
}

// Limits bounds the work done on untrusted input. A zero field means the
// default given beside it.
type Limits struct {
	// MaxDepth is the deepest ASN.1 nesting. Default 64.
	MaxDepth int
	// MaxElements is the most elements in one ASN.1 constructed element.
	// Default 1048576.
	MaxElements int
	// MaxContentSize is the most content a call holds in memory. Default
	// 256 MiB.
	MaxContentSize int64
	// MaxMessageOverhead is the most memory a streaming call holds for
	// everything that is not content: certificates, revocation lists, signer
	// and recipient records. Default 16 MiB.
	MaxMessageOverhead int
	// MaxSigners is the most signers of one message. Default 64.
	MaxSigners int
	// MaxCountersignatureDepth is how far countersignatures of
	// countersignatures are followed: 1 judges only those over a signer's own
	// signature. Default 4.
	MaxCountersignatureDepth int
	// MaxCertificates is the most certificates, and the most revocation
	// lists, carried in one message. Default 1024.
	MaxCertificates int
	// MaxAttributes is the most attributes in one set. Default 64.
	MaxAttributes int
	// MaxRecipients is the most recipients of one message. Default 1024.
	MaxRecipients int
	// MaxPBKDF2Iterations is the most PBKDF2 work one call accepts from a
	// message. Default 10,000,000.
	MaxPBKDF2Iterations int
	// MaxDecompressedSize is the most output decompression produces. Default
	// 1 GiB.
	MaxDecompressedSize int64
	// MaxDecompressionRatio is the most output decompression produces per byte
	// of compressed input. Zero means no limit beyond MaxDecompressedSize.
	MaxDecompressionRatio int
	// MaxRSABits is the largest RSA modulus used. Default 16384.
	MaxRSABits int
	// MaxPackets is the most OpenPGP packets read from data held in memory,
	// such as a keyring. Default 1048576.
	MaxPackets int
	// MaxSubpackets is the most subpackets of one OpenPGP signature. Default
	// 1024.
	MaxSubpackets int
	// MaxPacketSize is the largest OpenPGP packet body held in memory, other
	// than message content, which MaxContentSize bounds. Default 16 MiB.
	MaxPacketSize int
	// MaxMPIBits is the largest OpenPGP multiprecision integer. Default 16384.
	MaxMPIBits int
	// MaxSaltSize is the longest key-derivation salt read from a key file, in
	// bytes. Default 1024.
	MaxSaltSize int
	// MaxKDFMemory is the most working memory of one password-based key
	// derivation, in bytes. Default 2 GiB.
	MaxKDFMemory int64
	// MaxScryptWork is the most scrypt work, N*r*p summed over one call.
	// Default 1<<26.
	MaxScryptWork int64
	// MaxBcryptRounds is the most bcrypt rounds of an OpenSSH key. Default
	// 4096.
	MaxBcryptRounds int
	// MaxBags is the most bags of a PKCS #12 file. Default 4096.
	MaxBags int
	// MaxSafes is the most parts of a PKCS #12 file's authenticated safe.
	// Default 256.
	MaxSafes int
	// MaxSafeNesting is the deepest nesting of PKCS #12 safe contents.
	// Default 4.
	MaxSafeNesting int
}

// WithDefaults returns l with every zero or negative field replaced by its
// default.
func (l Limits) WithDefaults() Limits {
	def := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&l.MaxDepth, 64)
	def(&l.MaxElements, 1<<20)
	def(&l.MaxMessageOverhead, 16<<20)
	def(&l.MaxSigners, 64)
	def(&l.MaxCountersignatureDepth, 4)
	def(&l.MaxCertificates, 1024)
	def(&l.MaxAttributes, 64)
	def(&l.MaxRecipients, 1024)
	def(&l.MaxPBKDF2Iterations, 10_000_000)
	def(&l.MaxRSABits, 16384)
	def(&l.MaxPackets, 1<<20)
	def(&l.MaxSubpackets, 1024)
	def(&l.MaxPacketSize, 16<<20)
	def(&l.MaxMPIBits, 16384)
	def(&l.MaxSaltSize, 1024)
	def(&l.MaxBcryptRounds, 4096)
	def(&l.MaxBags, 4096)
	def(&l.MaxSafes, 256)
	def(&l.MaxSafeNesting, 4)
	if l.MaxKDFMemory <= 0 {
		l.MaxKDFMemory = 2 << 30
	}
	if l.MaxScryptWork <= 0 {
		l.MaxScryptWork = 1 << 26
	}
	if l.MaxContentSize <= 0 {
		l.MaxContentSize = 256 << 20
	}
	if l.MaxDecompressedSize <= 0 {
		l.MaxDecompressedSize = 1 << 30
	}
	return l
}

const (
	refSHA1   = "NIST SP 800-131A; RFC 6194"
	refMD5    = "RFC 6151"
	refLegacy = "NIST SP 800-131A; RFC 8429"
	refCBC    = "RFC 5084; RFC 8551"
	refCNSA2  = "NSA CNSA 2.0"
)

// AllowExistingMD5 lets existing signatures that use MD5 be verified, flagged.
// Every preset refuses them, because colliding messages under MD5 can be made
// for a chosen target: a valid MD5 signature does not show that the signer saw
// this content. Use it only to read old documents, and treat the result
// accordingly. MD5 is still never used for new data.
//
//	p := policy.Standard()
//	p.AllowExistingMD5()
func (p *Policy) AllowExistingMD5() {
	if p.Rules == nil {
		p.Rules = map[Algorithm]Rule{}
	}
	p.Rules[MD5] = Rule{New: Rejected, Existing: Flagged, Reason: "MD5 collisions are practical", Reference: refMD5}
}

// Standard returns the default policy. SHA-1 and MD5 are never used for new
// data. SHA-1 is flagged when read, and rejected from 2031; MD5 is rejected
// unless [Policy.AllowExistingMD5] is called. New RSA keys need 2048 bits and keys under 1024 bits are not read. CBC, which cannot
// detect alteration, is flagged; 3DES and RC2 are read only and flagged.
func Standard() *Policy {
	ok := Rule{New: Accepted, Existing: Accepted}
	cbc := Rule{New: Flagged, Existing: Flagged, Reason: "CBC does not detect alteration", Reference: refCBC}
	legacy := Rule{New: Rejected, Existing: Flagged, Reason: "legacy cipher, read only", Reference: refLegacy}
	p := &Policy{MinRSABits: 2048, MinRSABitsExisting: 1024, Rules: map[Algorithm]Rule{
		SHA1: {New: Rejected, Existing: Flagged, ExistingRejectedFrom: time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC),
			Reason: "SHA-1 collisions are practical", Reference: refSHA1},
		MD5:       {New: Rejected, Existing: Rejected, Reason: "MD5 collisions are practical", Reference: refMD5},
		AES128CBC: cbc, AES192CBC: cbc, AES256CBC: cbc,
		RSAOAEPSHA1:  {New: Flagged, Existing: Flagged, Reason: "SHA-1 is legacy, kept for readers that know no other RSAES-OAEP", Reference: refSHA1},
		RSAPKCS1v15:  {New: Flagged, Existing: Flagged, Reason: "the padding invites chosen-ciphertext attacks on the recipient", Reference: "RFC 8017 7.2"},
		TripleDESCBC: legacy, RC2CBC: legacy,
		DSA:  {New: Rejected, Existing: Flagged, Reason: "DSA is withdrawn for new signatures", Reference: "FIPS 186-5"},
		P224: {New: Flagged, Existing: Accepted, Reason: "below 128-bit security", Reference: "NIST SP 800-57 Part 1"},
	}}
	// The composites of package composite, under the names of their drafts.
	for _, a := range composite.SignatureAlgorithms() {
		p.Rules[Algorithm(a.String())] = ok
	}
	for _, a := range composite.KEMAlgorithms() {
		p.Rules[Algorithm(a.String())] = ok
	}
	for _, a := range []Algorithm{SHA224, SHA256, SHA384, SHA512, SHA3_256, SHA3_384, SHA3_512, SHAKE256, SHAKE128,
		RSA, P256, P384, P521, Ed25519, Ed448, X25519, X448, MLKEM768, MLKEM1024, MLDSA65, MLDSA87,
		AES128GCM, AES192GCM, AES256GCM, AES128CCM, AES192CCM, AES256CCM, ChaCha20Poly1305,
		BrainpoolP256r1, BrainpoolP384r1, BrainpoolP512r1,
		MLKEM512, MLDSA44} {
		p.Rules[a] = ok
	}
	for _, a := range []Algorithm{
		SLHDSASHA2128s, SLHDSASHAKE128s, SLHDSASHA2128f, SLHDSASHAKE128f, SLHDSASHA2192s, SLHDSASHAKE192s,
		SLHDSASHA2192f, SLHDSASHAKE192f, SLHDSASHA2256s, SLHDSASHAKE256s, SLHDSASHA2256f, SLHDSASHAKE256f,
		LMS, HSS, XMSS, XMSSMT} {
		p.Rules[a] = ok
	}
	return p
}

// Strict returns a policy for new systems: no SHA-1, MD5, P-224, CBC or legacy
// ciphers in any direction, RSA of 3072 bits for new data and 2048 to read.
func Strict() *Policy {
	p := Standard()
	p.MinRSABits, p.MinRSABitsExisting = 3072, 2048
	for a, r := range p.Rules {
		if r.New != Accepted || r.Existing != Accepted {
			r.New, r.Existing = Rejected, Rejected
			p.Rules[a] = r
		}
	}
	return p
}

// CNSA2 returns a policy following the NSA Commercial National Security
// Algorithm Suite 2.0: new data uses only ML-DSA-87, ML-KEM-1024, AES-256 and
// SHA-384 or SHA-512. Existing data signed or encrypted with other sound
// algorithms is still read and flagged.
func CNSA2() *Policy {
	p := Strict()
	keep := map[Algorithm]bool{MLDSA87: true, MLKEM1024: true, AES256GCM: true, SHA384: true, SHA512: true}
	for a, r := range p.Rules {
		if !keep[a] && r.New != Rejected {
			p.Rules[a] = Rule{New: Rejected, Existing: Flagged, Reason: "not in the CNSA 2.0 suite", Reference: refCNSA2}
		}
	}
	return p
}
