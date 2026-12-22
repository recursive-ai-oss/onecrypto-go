package onecrypto

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"slices"
	"time"
	"unicode/utf8"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/mldsa"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

var oidRSAEncryption = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}

// SigningInput says what a [PreparedSignature] hands to the key.
type SigningInput int

// The inputs.
const (
	// InputDigest is the digest of the message, for RSA and ECDSA.
	InputDigest SigningInput = iota + 1
	// InputMessage is the message itself.
	InputMessage
	// InputMu is the ML-DSA message representative of FIPS 204, for a key that
	// signs it (mldsa.Options.Mu).
	InputMu
)

// String returns "digest", "message" or "mu".
func (i SigningInput) String() string {
	switch i {
	case InputDigest:
		return "digest"
	case InputMessage:
		return "message"
	case InputMu:
		return "mu"
	}
	return "unknown"
}

// PrepareOptions is what a [PreparedSignature] carries besides the key, the
// scheme and the data. A nil *PrepareOptions is the zero value.
type PrepareOptions struct {
	// Purpose is a label of the caller's that travels with the state, so that
	// the second step can tell what it is completing. At most 1024 bytes of
	// UTF-8.
	Purpose string
	// Policy refuses weak keys and hashes for new signatures. Nil means
	// policy.Standard. SHA-1 is refused whatever it says.
	Policy *policy.Policy
}

// PreparedSignature is the first step of signing with a key that is elsewhere:
// on another machine, behind an approval, or reached later. Have
// [PreparedSignature.ToSign] signed with [PreparedSignature.SignerOpts] and give
// the result to [PreparedSignature.Complete]. It serialises with
// [PreparedSignature.MarshalBinary] and holds no secret.
//
// For certificates, CRLs and requests use pkix.Prepared, and for CMS and
// XML signatures the two steps of those packages.
type PreparedSignature struct {
	scheme  SignatureScheme
	key     pkix.PublicKeyInfo
	pub     crypto.PublicKey
	input   SigningInput
	toSign  []byte
	purpose string
}

const (
	maxPreparedData = 64 << 20
	maxPurpose      = 1024
)

// PrepareSignature prepares a signature over message by the holder of the
// private key of pub.
func PrepareSignature(pub crypto.PublicKey, scheme SignatureScheme, message []byte, opts *PrepareOptions) (*PreparedSignature, error) {
	input := InputMessage
	if scheme.SignsDigest() {
		input = InputDigest
		if scheme.Fits(pub) {
			message = scheme.digest(message)
		}
	}
	return prepare(pub, scheme, input, message, opts)
}

// PrepareSignatureDigest is [PrepareSignature] for a message of which only the
// digest is at hand. It is for RSA and ECDSA. Nothing can check that digest is
// the digest of the message meant.
func PrepareSignatureDigest(pub crypto.PublicKey, scheme SignatureScheme, digest []byte, opts *PrepareOptions) (*PreparedSignature, error) {
	if err := scheme.checkDigest(digest); err != nil {
		return nil, err
	}
	return prepare(pub, scheme, InputDigest, digest, opts)
}

// PrepareSignatureMu prepares an ML-DSA signature over message for a signer
// that takes the message representative mu instead of the message, so that a
// long message stays here.
func PrepareSignatureMu(pub crypto.PublicKey, scheme SignatureScheme, message []byte, opts *PrepareOptions) (*PreparedSignature, error) {
	k, err := scheme.resolve(pub)
	if err != nil {
		return nil, err
	}
	m, ok := k.(*mldsa.PublicKey)
	if !ok {
		return nil, errs.New(errs.ErrUnsupported, "onecrypto: only ML-DSA signs a message representative")
	}
	mu, err := m.Mu(message, &mldsa.Options{Context: scheme.Context})
	if err != nil {
		return nil, err
	}
	return prepare(pub, scheme, InputMu, mu, opts)
}

func prepare(pub crypto.PublicKey, scheme SignatureScheme, input SigningInput, toSign []byte, opts *PrepareOptions) (*PreparedSignature, error) {
	var o PrepareOptions
	if opts != nil {
		o = *opts
	}
	k, err := scheme.resolve(pub)
	if err != nil {
		return nil, err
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
	if len(toSign) > maxPreparedData || len(o.Purpose) > maxPurpose {
		return nil, errs.New(errs.ErrLimit, "onecrypto: the data or the purpose is too long to prepare")
	}
	if !utf8.ValidString(o.Purpose) {
		return nil, errs.New(errs.ErrFormat, "onecrypto: the purpose is not UTF-8")
	}
	if scheme.Hash == crypto.SHA1 {
		return nil, errs.New(errs.ErrPolicy, "onecrypto: SHA-1 is not used for new signatures")
	}
	if err := o.Policy.CheckKey(k, policy.Sign, time.Time{}).Err(); err != nil {
		return nil, err
	}
	if scheme.Hash != 0 {
		if err := o.Policy.Check(policy.HashAlgorithm(scheme.Hash), policy.Sign, time.Time{}).Err(); err != nil {
			return nil, err
		}
	}
	return &PreparedSignature{scheme: scheme, key: *info, pub: k, input: input, toSign: bytes.Clone(toSign), purpose: o.Purpose}, nil
}

// Scheme returns the signature scheme.
func (p *PreparedSignature) Scheme() SignatureScheme { return p.scheme }

// PublicKey returns the key that is to sign.
func (p *PreparedSignature) PublicKey() pkix.PublicKeyInfo { return p.key }

// Input says what [PreparedSignature.ToSign] is.
func (p *PreparedSignature) Input() SigningInput { return p.input }

// Purpose returns the caller's label.
func (p *PreparedSignature) Purpose() string { return p.purpose }

// ToSign returns what the key is to be given.
func (p *PreparedSignature) ToSign() []byte { return bytes.Clone(p.toSign) }

// SignerOpts returns what a crypto.Signer is to be given.
func (p *PreparedSignature) SignerOpts() crypto.SignerOpts {
	if p.input == InputMu {
		return &mldsa.Options{Mu: true}
	}
	return p.scheme.SignerOpts()
}

// Verify checks a signature made elsewhere. An ECDSA signature may be in DER, as
// a crypto.Signer returns it, or in the form of the scheme.
func (p *PreparedSignature) Verify(signature []byte) error {
	_, err := p.Complete(signature)
	return err
}

// Complete checks a signature made elsewhere against the prepared key and data,
// and returns it in the form of the scheme. Nothing is returned for a signature
// that does not verify.
func (p *PreparedSignature) Complete(signature []byte) ([]byte, error) {
	if p.scheme.FixedSize {
		if d, ok := p.scheme.asDER(p.pub, signature); ok {
			if out, err := p.scheme.finish(p.pub, p.toSign, d, p.SignerOpts()); err == nil {
				return out, nil
			}
		}
	}
	return p.scheme.finish(p.pub, p.toSign, signature, p.SignerOpts())
}

// SignWith signs with signer, which must hold the prepared key, and completes.
func (p *PreparedSignature) SignWith(signer crypto.Signer) ([]byte, error) {
	if signer == nil {
		return nil, errs.New(errs.ErrWrongKey, "onecrypto: no signer")
	}
	if _, ok := signer.(messageSigner); ok && p.input == InputDigest {
		return nil, errs.New(errs.ErrUnsupported, "onecrypto: this key signs messages, and only the digest was prepared")
	}
	signature, err := signer.Sign(rand.Reader, p.ToSign(), p.SignerOpts())
	if err != nil {
		return nil, err
	}
	return p.Complete(signature)
}

type preparedState struct {
	Version   int
	Algorithm int
	Hash      int
	Context   []byte
	Fixed     bool
	Input     int
	Key       asn1.RawValue
	ToSign    []byte
	Purpose   string `asn1:"utf8"`
}

type preparedEnvelope struct {
	Version int
	State   []byte
	Check   []byte
}

const preparedVersion = 1

// MarshalBinary encodes the state. The encoding carries a checksum against
// damage, not against alteration: whoever can change a stored state can change
// what gets signed.
func (p *PreparedSignature) MarshalBinary() ([]byte, error) {
	state, err := asn1.Marshal(preparedState{Version: preparedVersion, Algorithm: int(p.scheme.Algorithm),
		Hash: int(p.scheme.Hash), Context: []byte(p.scheme.Context), Fixed: p.scheme.FixedSize, Input: int(p.input),
		Key: asn1.RawValue{FullBytes: p.key.Raw}, ToSign: p.toSign, Purpose: p.purpose})
	if err != nil {
		return nil, errs.Wrap(errs.ErrFormat, "onecrypto: cannot encode the prepared signature", err)
	}
	sum := sha256.Sum256(state)
	return asn1.Marshal(preparedEnvelope{preparedVersion, state, sum[:]})
}

// ParsePreparedSignature reads a state written by
// [PreparedSignature.MarshalBinary]. Look at what it holds before signing it for
// someone else. A nil opts.Policy is policy.Standard; reading a state does not
// loosen what preparing one refuses. The purpose is that of the state.
func ParsePreparedSignature(data []byte, opts *PrepareOptions) (*PreparedSignature, error) {
	bad := errs.New(errs.ErrFormat, "onecrypto: not a prepared signature, or a damaged one")
	if len(data) > maxPreparedData+1<<16 {
		return nil, errs.New(errs.ErrLimit, "onecrypto: the prepared signature is too long")
	}
	var e preparedEnvelope
	if rest, err := asn1.Unmarshal(data, &e); err != nil || len(rest) != 0 {
		return nil, bad
	}
	if e.Version != preparedVersion {
		return nil, errs.New(errs.ErrFormat, "onecrypto: unknown version of a prepared signature")
	}
	sum := sha256.Sum256(e.State)
	if !bytes.Equal(sum[:], e.Check) {
		return nil, bad
	}
	var s preparedState
	if rest, err := asn1.Unmarshal(e.State, &s); err != nil || len(rest) != 0 || s.Version != preparedVersion {
		return nil, bad
	}
	key, err := pkix.ParsePublicKeyInfo(s.Key.FullBytes)
	if err != nil {
		return nil, bad
	}
	scheme := SignatureScheme{Algorithm: SignatureAlgorithm(s.Algorithm), Hash: crypto.Hash(s.Hash), Context: string(s.Context), FixedSize: s.Fixed}
	input := SigningInput(s.Input)
	if !scheme.Fits(key) || !slices.Contains([]SigningInput{InputDigest, InputMessage, InputMu}, input) ||
		scheme.SignsDigest() != (input == InputDigest) || input == InputMu && (scheme.Algorithm != MLDSA || len(s.ToSign) != 64) ||
		input == InputDigest && len(s.ToSign) != scheme.Hash.Size() {
		return nil, bad
	}
	var o PrepareOptions
	if opts != nil {
		o = *opts
	}
	o.Purpose = s.Purpose
	p, err := prepare(key, scheme, input, s.ToSign, &o)
	if err != nil {
		return nil, err
	}
	// One encoding per state: anything else was not written here.
	if again, err := p.MarshalBinary(); err != nil || !bytes.Equal(again, data) {
		return nil, bad
	}
	return p, nil
}
