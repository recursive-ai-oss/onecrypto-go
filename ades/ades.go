// Package ades signs, extends and verifies advanced electronic signatures of
// the ETSI baseline levels. It implements XAdES (ETSI EN 319 132-1), from B-B
// to B-LTA, over the XML signatures of package xmldsig, with validation after
// ETSI EN 319 102-1.
//
// # Trust and evidence
//
// Nothing is ever fetched. Trust anchors, further certificates, revocation
// lists and OCSP responses come from the caller in [VerifyOptions] or from the
// signature itself, and time-stamps from a [Timestamper] the caller supplies.
//
// # Verdicts
//
// Verification answers several questions apart: is the signature sound
// (integrity), does it name the certificate that made it, does that
// certificate chain to a trust anchor, was it revoked, and do the time-stamps
// hold. [Indication] sums them up. Missing information is Indeterminate, never
// TotalPassed.
//
// # What is not checked
//
// Time-stamps on data objects, counter-signatures, the contents of a signature
// policy, attribute certificates and the distributed form of the archive
// time-stamp are not evaluated. Trusted Lists and qualification are outside
// this package.
package ades

import (
	"context"
	"crypto"
	"crypto/x509"
	"strconv"
	"time"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/xmldsig"
)

// Level is a baseline level. The zero value is no level.
type Level uint8

// The baseline levels, each holding what the one before holds.
const (
	LevelNone Level = iota
	// LevelB is a signature with its signing time and certificate signed.
	LevelB
	// LevelT adds a time-stamp over the signature.
	LevelT
	// LevelLT adds the certificates and revocation data needed to verify.
	LevelLT
	// LevelLTA adds an archive time-stamp over all of it.
	LevelLTA
)

// String returns "B-B", "B-T", "B-LT", "B-LTA" or "none".
func (l Level) String() string {
	switch l {
	case LevelB:
		return "B-B"
	case LevelT:
		return "B-T"
	case LevelLT:
		return "B-LT"
	case LevelLTA:
		return "B-LTA"
	}
	return "none"
}

// Indication is the outcome of the validation of a signature (EN 319 102-1
// section 5.1.3). The zero value is Indeterminate.
type Indication uint8

// The indications.
const (
	// Indeterminate means that the information at hand neither shows the
	// signature to be valid nor to be invalid.
	Indeterminate Indication = iota
	// TotalPassed means the signature is valid.
	TotalPassed
	// TotalFailed means the signature is invalid.
	TotalFailed
)

// String returns the name EN 319 102-1 gives the indication.
func (i Indication) String() string {
	switch i {
	case TotalPassed:
		return "TOTAL-PASSED"
	case TotalFailed:
		return "TOTAL-FAILED"
	}
	return "INDETERMINATE"
}

// SubIndication says why a signature is not TotalPassed, in the words of EN
// 319 102-1 section 5.1.3.
type SubIndication string

// The sub-indications this package reports.
const (
	FormatFailure                SubIndication = "FORMAT_FAILURE"
	HashFailure                  SubIndication = "HASH_FAILURE"
	SigCryptoFailure             SubIndication = "SIG_CRYPTO_FAILURE"
	SigConstraintsFailure        SubIndication = "SIG_CONSTRAINTS_FAILURE"
	CryptoConstraintsFailure     SubIndication = "CRYPTO_CONSTRAINTS_FAILURE_NO_POE"
	SignedDataNotFound           SubIndication = "SIGNED_DATA_NOT_FOUND"
	NoSigningCertificateFound    SubIndication = "NO_SIGNING_CERTIFICATE_FOUND"
	NoCertificateChainFound      SubIndication = "NO_CERTIFICATE_CHAIN_FOUND"
	ChainConstraintsFailure      SubIndication = "CHAIN_CONSTRAINTS_FAILURE"
	OutOfBoundsNoProof           SubIndication = "OUT_OF_BOUNDS_NO_POE"
	RevokedNoProof               SubIndication = "REVOKED_NO_POE"
	RevokedCANoProof             SubIndication = "REVOKED_CA_NO_POE"
	RevocationDataNotYetObtained SubIndication = "TRY_LATER"
)

// Check is the outcome of one question about a signature. The zero value is
// NotChecked.
type Check uint8

// The outcomes.
const (
	NotChecked Check = iota
	Passed
	Failed
)

// String returns "not checked", "passed" or "failed".
func (c Check) String() string {
	switch c {
	case Passed:
		return "passed"
	case Failed:
		return "failed"
	}
	return "not checked"
}

// ChainStatus says whether a certificate is trusted, as in [cms.SignerResult].
type ChainStatus = cms.ChainStatus

// The chain statuses.
const (
	ChainNotChecked = cms.ChainNotChecked
	ChainUntrusted  = cms.ChainUntrusted
	ChainUnknown    = cms.ChainUnknown
	ChainTrusted    = cms.ChainTrusted
)

// RevocationStatus says what is known about revocation.
type RevocationStatus = cms.RevocationStatus

// The revocation statuses.
const (
	RevocationUnknown = cms.RevocationUnknown
	RevocationGood    = cms.RevocationGood
	RevocationRevoked = cms.RevocationRevoked
)

// Timestamper obtains RFC 3161 time-stamps, from a time-stamping authority
// over whatever transport the caller chooses.
type Timestamper interface {
	// Timestamp returns the DER TimeStampToken over digest, which was made
	// with hash. The token should carry the certificate of the authority.
	// The token is checked before it is put in a signature.
	Timestamp(ctx context.Context, hash crypto.Hash, digest []byte) (token []byte, err error)
}

// TimestamperFunc makes a function a [Timestamper].
type TimestamperFunc func(ctx context.Context, hash crypto.Hash, digest []byte) ([]byte, error)

// Timestamp calls f.
func (f TimestamperFunc) Timestamp(ctx context.Context, hash crypto.Hash, digest []byte) ([]byte, error) {
	return f(ctx, hash, digest)
}

// VerifyOptions holds what to trust, the evidence the caller has, and what to
// require. The zero value trusts nothing: no signature is TotalPassed without
// Roots.
type VerifyOptions struct {
	// Roots are the trust anchors, for signers and for time-stamping
	// authorities.
	Roots []*x509.Certificate
	// Certificates are untrusted certificates that may be the signer's or
	// complete a path, besides those in the signature.
	Certificates []*x509.Certificate
	// CRLs holds DER revocation lists.
	CRLs [][]byte
	// OCSPResponses holds DER OCSPResponse structures.
	OCSPResponses [][]byte
	// Time is the instant of verification. Zero means now. A signature with a
	// trusted time-stamp is judged at the time-stamp's time.
	Time time.Time
	// AllowUnknownRevocation accepts a path for which the revocation status
	// cannot be established. A certificate known to be revoked is refused all
	// the same.
	AllowUnknownRevocation bool
	// Policy judges algorithms and keys. Nil means policy.Standard.
	Policy *policy.Policy

	// Resolver reads the content of external references.
	Resolver xmldsig.Resolver
	// Transforms implements further transforms, as in
	// [xmldsig.VerifyOptions].
	Transforms map[string]xmldsig.TransformFunc
	// RequireManifests fails a signature with a signed ds:Manifest in which a
	// reference does not check out. By default the entries are only reported,
	// as XML Signature 1.1 section 5.1 leaves them to the application.
	RequireManifests bool
	// Limits bounds the XML reader.
	Limits xmldsig.Limits
}

func (o *VerifyOptions) clone() VerifyOptions {
	var c VerifyOptions
	if o != nil {
		c = *o
	}
	if c.Policy == nil {
		c.Policy = policy.Standard()
	}
	if c.Time.IsZero() {
		c.Time = time.Now()
	}
	return c
}

// VerifyError is the reason a signature is not TotalPassed.
type VerifyError struct {
	// Signature is the index of the signature in the result.
	Signature     int
	Indication    Indication
	SubIndication SubIndication
	// Err carries the detail and matches one of the onecrypto error
	// categories.
	Err error
}

func (e *VerifyError) Error() string {
	s := "ades: signature " + strconv.Itoa(e.Signature) + ": " + e.Indication.String() + " " + string(e.SubIndication)
	if e.Err != nil {
		s += ": " + e.Err.Error()
	}
	return s
}

// Unwrap returns the detail.
func (e *VerifyError) Unwrap() error { return e.Err }

var (
	// ErrNoSignatures is returned for a document without a signature. Nothing
	// was verified. It matches onecrypto.ErrFormat.
	ErrNoSignatures = errs.New(errs.ErrFormat, "ades: the document has no signature, nothing was verified")
	// ErrValidationData is returned when a level cannot be reached because a
	// certificate or revocation data is missing. It matches
	// onecrypto.ErrPolicy.
	ErrValidationData = errs.New(errs.ErrPolicy, "ades: the validation data needed for this level is missing")
)

func formatError(msg string) error { return errs.New(errs.ErrFormat, "ades: "+msg) }
func unsupported(msg string) error { return errs.New(errs.ErrUnsupported, "ades: "+msg) }
func refused(msg string) error     { return errs.New(errs.ErrPolicy, "ades: "+msg) }
func tampered(msg string) error    { return errs.New(errs.ErrTampered, "ades: "+msg) }
func limited(what string) error    { return errs.New(errs.ErrLimit, "ades: "+what+" limit exceeded") }
