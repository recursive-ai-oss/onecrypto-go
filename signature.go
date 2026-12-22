package onecrypto

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	_ "crypto/sha1" // for checking old signatures
	_ "crypto/sha256"
	_ "crypto/sha512"
	"crypto/x509"
	"io"
	"slices"
	"strconv"

	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/composite"
	"recursiveai.org/go/onecrypto/ed448"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/sigcheck"
	"recursiveai.org/go/onecrypto/lms"
	"recursiveai.org/go/onecrypto/mldsa"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/slhdsa"
	"recursiveai.org/go/onecrypto/xmss"
)

// SignatureAlgorithm is a family of signature algorithms.
type SignatureAlgorithm int

// The signature algorithms.
const (
	RSAPKCS1v15 SignatureAlgorithm = iota + 1
	RSAPSS
	ECDSA
	Ed25519
	Ed448
	MLDSA
	SLHDSA
	// HashBased is LMS, HSS, XMSS and XMSS^MT, told apart by the key.
	HashBased
	CompositeMLDSA
)

var algorithmNames = [...]string{"", "RSA PKCS #1 v1.5", "RSASSA-PSS", "ECDSA", "Ed25519", "Ed448", "ML-DSA", "SLH-DSA", "hash-based", "composite ML-DSA"}

// String returns the name of the algorithm.
func (a SignatureAlgorithm) String() string {
	if a > 0 && int(a) < len(algorithmNames) {
		return algorithmNames[a]
	}
	return "signature algorithm " + strconv.Itoa(int(a))
}

// SignatureScheme says how a signature is made or checked with a key: what a
// crypto.SignerOpts says, together with the algorithm and the form of the
// signature. The zero value is not a scheme; see [DefaultScheme].
//
// The methods that take a public key accept the key types of the standard
// library and of this module, and a pkix.PublicKeyInfo, which keeps the
// restriction of an RSASSA-PSS key.
type SignatureScheme struct {
	Algorithm SignatureAlgorithm
	// Hash is the message hash for RSA and ECDSA, and 0 for the others. SHA-1
	// is accepted when checking and refused when signing.
	Hash crypto.Hash
	// Context is the context string of Ed448, ML-DSA, SLH-DSA and composite
	// ML-DSA, at most 255 bytes.
	Context string
	// FixedSize asks for an ECDSA signature as r and s of fixed length
	// (IEEE P1363) instead of DER.
	FixedSize bool
}

// SignsDigest reports whether the key is given the digest of the message rather
// than the message.
func (s SignatureScheme) SignsDigest() bool {
	return s.Algorithm == RSAPKCS1v15 || s.Algorithm == RSAPSS || s.Algorithm == ECDSA
}

// SignerOpts returns the options a crypto.Signer is given for the scheme. PSS
// uses MGF1 on the same hash and a salt as long as the digest.
func (s SignatureScheme) SignerOpts() crypto.SignerOpts {
	switch s.Algorithm {
	case RSAPSS:
		return &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: s.Hash}
	case Ed448:
		return &ed448.Options{Context: s.Context}
	case MLDSA:
		return &mldsa.Options{Context: s.Context}
	case SLHDSA:
		return &slhdsa.Options{Context: s.Context}
	case CompositeMLDSA:
		return &composite.Options{Context: s.Context}
	}
	return s.Hash
}

// keyOf reads a public key, and the information that came with it if any.
func keyOf(pub crypto.PublicKey) (crypto.PublicKey, *pkix.PublicKeyInfo, error) {
	var info pkix.PublicKeyInfo
	switch k := pub.(type) {
	case pkix.PublicKeyInfo:
		info = k
	case *pkix.PublicKeyInfo:
		if k == nil {
			return nil, nil, errs.New(errs.ErrWrongKey, "onecrypto: no public key")
		}
		info = *k
	default:
		if pub == nil {
			return nil, nil, errs.New(errs.ErrWrongKey, "onecrypto: no public key")
		}
		return pub, nil, nil
	}
	if t := info.KeyType(); t == pkix.KeyRSAPSS || t == pkix.KeyRSAOAEP {
		// pkix.PublicKeyInfo.Key leaves these to the caller, who knows the
		// restriction they carry.
		k, err := x509.ParsePKCS1PublicKey(info.PublicKey)
		if err != nil {
			return nil, nil, errs.Wrap(errs.ErrFormat, "onecrypto: malformed RSA public key", err)
		}
		return k, &info, nil
	}
	k, err := info.Key()
	if err != nil {
		return nil, nil, err
	}
	return k, &info, nil
}

// DefaultScheme returns the scheme a key signs with when none is chosen: RSA
// with PKCS #1 v1.5 and SHA-256 (RSASSA-PSS for an RSA-PSS key, with the hash
// its parameters name), ECDSA in DER
// with the hash of the size of the curve, and otherwise the one algorithm of the
// key.
func DefaultScheme(pub crypto.PublicKey) (SignatureScheme, error) {
	k, info, err := keyOf(pub)
	if err != nil {
		return SignatureScheme{}, err
	}
	switch k.(type) {
	case *rsa.PublicKey:
		if info != nil && info.KeyType() == pkix.KeyRSAPSS {
			hash, _, _, restricted, err := info.PSSRestriction()
			if err != nil {
				return SignatureScheme{}, err
			}
			if !restricted {
				hash = crypto.SHA256
			}
			s := SignatureScheme{Algorithm: RSAPSS, Hash: hash}
			// A scheme cannot say another mask hash or a longer salt.
			if hash == crypto.SHA1 || !s.Fits(*info) {
				return SignatureScheme{}, errs.New(errs.ErrUnsupported, "onecrypto: no signature scheme signs within the restriction of the key")
			}
			return s, nil
		}
		return SignatureScheme{Algorithm: RSAPKCS1v15, Hash: crypto.SHA256}, nil
	case *ecdsa.PublicKey, *brainpool.PublicKey:
		s := SignatureScheme{Algorithm: ECDSA, Hash: crypto.SHA256}
		switch n := sigcheck.OrderSize(k); {
		case n > 48:
			s.Hash = crypto.SHA512
		case n > 32:
			s.Hash = crypto.SHA384
		}
		return s, nil
	}
	if a := familyOf(k); a != 0 {
		return SignatureScheme{Algorithm: a}, nil
	}
	return SignatureScheme{}, errs.New(errs.ErrUnsupported, "onecrypto: the key does not sign")
}

// familyOf is the algorithm of a key that has only one.
func familyOf(k crypto.PublicKey) SignatureAlgorithm {
	switch k.(type) {
	case ed25519.PublicKey:
		return Ed25519
	case ed448.PublicKey:
		return Ed448
	case *mldsa.PublicKey:
		return MLDSA
	case *slhdsa.PublicKey:
		return SLHDSA
	case *composite.PublicKey:
		return CompositeMLDSA
	case lms.PublicKey, lms.HSSPublicKey, xmss.PublicKey, xmss.MTPublicKey:
		return HashBased
	}
	return 0
}

// Fits reports whether the scheme is one the key can sign with.
func (s SignatureScheme) Fits(pub crypto.PublicKey) bool {
	_, err := s.resolve(pub)
	return err == nil
}

func (s SignatureScheme) resolve(pub crypto.PublicKey) (crypto.PublicKey, error) {
	k, info, err := keyOf(pub)
	if err != nil {
		return nil, err
	}
	unfit := errs.New(errs.ErrWrongKey, "onecrypto: the signature scheme does not fit the key")
	hashed := slices.Contains([]crypto.Hash{crypto.SHA1, crypto.SHA256, crypto.SHA384, crypto.SHA512}, s.Hash)
	context := s.Algorithm == Ed448 || s.Algorithm == MLDSA || s.Algorithm == SLHDSA || s.Algorithm == CompositeMLDSA
	if s.SignsDigest() != hashed || !s.SignsDigest() && s.Hash != 0 || s.FixedSize && s.Algorithm != ECDSA ||
		s.Context != "" && !context || len(s.Context) > 255 {
		return nil, unfit
	}
	var fits bool
	switch k.(type) {
	case *rsa.PublicKey:
		fits = s.Algorithm == RSAPSS ||
			s.Algorithm == RSAPKCS1v15 && (info == nil || info.KeyType() != pkix.KeyRSAPSS)
		if info != nil && info.KeyType() == pkix.KeyRSAOAEP {
			fits = false
		}
	case *ecdsa.PublicKey, *brainpool.PublicKey:
		fits = s.Algorithm == ECDSA
	default:
		fits = s.Algorithm != 0 && s.Algorithm == familyOf(k)
	}
	if !fits {
		return nil, unfit
	}
	if info != nil && s.Algorithm == RSAPSS {
		// RFC 4055 3.3: the parameters of an RSASSA-PSS key restrict the hash,
		// the mask function and the least salt length of its signatures. The
		// scheme always has MGF1 on the same hash and a salt as long as it.
		hash, mgf, salt, restricted, err := info.PSSRestriction()
		if err != nil {
			return nil, err
		}
		if restricted && (s.Hash != hash || s.Hash != mgf || s.Hash.Size() < salt) {
			return nil, unfit
		}
	}
	return k, nil
}

// AlgorithmIdentifier returns the DER of the X.509 AlgorithmIdentifier that
// stands beside signatures of the scheme by the key. Schemes with a context or
// a fixed-size form have none.
func (s SignatureScheme) AlgorithmIdentifier(pub crypto.PublicKey) ([]byte, error) {
	k, err := s.resolve(pub)
	if err != nil {
		return nil, err
	}
	if s.FixedSize || s.Context != "" {
		return nil, errs.New(errs.ErrUnsupported, "onecrypto: the signature scheme has no X.509 identifier")
	}
	_, info, err := keyOf(pub)
	if err != nil {
		return nil, err
	}
	if info == nil {
		i, err := pkix.NewPublicKeyInfo(k)
		if err != nil {
			return nil, err
		}
		info = &i
	}
	// An empty SEQUENCE stands for the structure that would be signed.
	p, err := pkix.PrepareMessage([]byte{0x30, 0}, *info, &pkix.SignatureOptions{Hash: s.Hash, PSS: s.Algorithm == RSAPSS})
	if err != nil {
		return nil, err
	}
	return p.AlgorithmDER()
}

// messageSigner has the method of crypto.MessageSigner (Go 1.25): a key that
// hashes the message itself, as an ssh-agent does.
type messageSigner interface {
	SignMessage(random io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error)
}

func (s SignatureScheme) digest(message []byte) []byte {
	h := s.Hash.New()
	h.Write(message)
	return h.Sum(nil)
}

// writable refuses to make a signature over a hash that is only read.
func (s SignatureScheme) writable() error {
	if s.Hash == crypto.SHA1 {
		return errs.New(errs.ErrPolicy, "onecrypto: SHA-1 is not used for new signatures")
	}
	return nil
}

// Sign signs message with the key and checks the result against the key's
// public key before returning it, so that a faulty or hostile token or service
// cannot pass off anything else.
//
// A signer with a SignMessage method is given the message. SHA-1 signatures
// are not made.
func (s SignatureScheme) Sign(signer crypto.Signer, message []byte) ([]byte, error) {
	if signer == nil {
		return nil, errs.New(errs.ErrWrongKey, "onecrypto: no signer")
	}
	pub, err := s.resolve(signer.Public())
	if err != nil {
		return nil, err
	}
	if err := s.writable(); err != nil {
		return nil, err
	}
	input := message
	if s.SignsDigest() {
		input = s.digest(message)
		if m, ok := signer.(messageSigner); ok {
			sig, err := m.SignMessage(rand.Reader, message, s.SignerOpts())
			if err != nil {
				return nil, err
			}
			return s.finish(pub, input, sig, s.SignerOpts())
		}
	}
	return s.signInput(signer, pub, input, s.SignerOpts())
}

// SignDigest is [SignatureScheme.Sign] for a message of which only the digest
// is at hand. It is for RSA and ECDSA.
func (s SignatureScheme) SignDigest(signer crypto.Signer, digest []byte) ([]byte, error) {
	if signer == nil {
		return nil, errs.New(errs.ErrWrongKey, "onecrypto: no signer")
	}
	pub, err := s.resolve(signer.Public())
	if err != nil {
		return nil, err
	}
	if err := s.writable(); err != nil {
		return nil, err
	}
	if err := s.checkDigest(digest); err != nil {
		return nil, err
	}
	return s.signInput(signer, pub, digest, s.SignerOpts())
}

func (s SignatureScheme) checkDigest(digest []byte) error {
	if !s.SignsDigest() {
		return errs.New(errs.ErrUnsupported, "onecrypto: "+s.Algorithm.String()+" signs a message, not a digest")
	}
	if !s.Hash.Available() || len(digest) != s.Hash.Size() {
		return errs.New(errs.ErrFormat, "onecrypto: the digest has the wrong length for its hash")
	}
	return nil
}

func (s SignatureScheme) signInput(signer crypto.Signer, pub crypto.PublicKey, input []byte, opts crypto.SignerOpts) ([]byte, error) {
	// The signer gets a copy: what it returns is checked against the original.
	sig, err := signer.Sign(rand.Reader, bytes.Clone(input), opts)
	if err != nil {
		return nil, err
	}
	return s.finish(pub, input, sig, opts)
}

// finish checks a signature and puts it in the form the scheme asks for.
func (s SignatureScheme) finish(pub crypto.PublicKey, input, sig []byte, opts crypto.SignerOpts) ([]byte, error) {
	bad := errs.New(errs.ErrTampered, "onecrypto: the signature does not verify")
	if !sigcheck.Verify(pub, input, sig, opts) {
		return nil, bad
	}
	if !s.FixedSize {
		return bytes.Clone(sig), nil
	}
	fixed, ok := sigcheck.Fixed(sig, sigcheck.OrderSize(pub))
	if !ok {
		return nil, bad
	}
	return fixed, nil
}

// asDER returns a signature in the form the checks take: DER for ECDSA.
func (s SignatureScheme) asDER(pub crypto.PublicKey, sig []byte) ([]byte, bool) {
	if !s.FixedSize {
		return sig, true
	}
	n := sigcheck.OrderSize(pub)
	if n == 0 || len(sig) != 2*n {
		return nil, false
	}
	return sigcheck.DER(sig[:n], sig[n:]), true
}

func (s SignatureScheme) verify(pub crypto.PublicKey, input, sig []byte, opts crypto.SignerOpts) error {
	d, ok := s.asDER(pub, sig)
	if !ok || !sigcheck.Verify(pub, input, d, opts) {
		return errs.New(errs.ErrTampered, "onecrypto: the signature does not verify")
	}
	return nil
}

// Verify checks a signature over message. A nil error means only that the key
// signed the message under this scheme: it says nothing about whose the key is,
// and applies no policy, so a SHA-1 signature verifies.
func (s SignatureScheme) Verify(pub crypto.PublicKey, message, signature []byte) error {
	k, err := s.resolve(pub)
	if err != nil {
		return err
	}
	if s.SignsDigest() {
		message = s.digest(message)
	}
	return s.verify(k, message, signature, s.SignerOpts())
}

// VerifyDigest is [SignatureScheme.Verify] for a message of which only the
// digest is at hand. It is for RSA and ECDSA.
func (s SignatureScheme) VerifyDigest(pub crypto.PublicKey, digest, signature []byte) error {
	k, err := s.resolve(pub)
	if err != nil {
		return err
	}
	if err := s.checkDigest(digest); err != nil {
		return err
	}
	return s.verify(k, digest, signature, s.SignerOpts())
}
