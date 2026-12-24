// Package ades signs, extends and verifies advanced electronic signatures of
// the ETSI baseline levels, B-B to B-LTA: XAdES (ETSI EN 319 132-1) over the
// XML signatures of package xmldsig, CAdES (EN 319 122-1) over the CMS
// signatures of package cms, and the signatures of PDF files (PAdES, EN 319
// 142-1) from their octets, without reading PDF, and the containers of ASiC
// (EN 319 162-1). Validation follows ETSI EN 319 102-1.
//
// # Trust and evidence
//
// Nothing is ever fetched. Trust anchors, further certificates, revocation
// lists and OCSP responses come from the caller in [VerifyOptions] or from the
// signature itself, and time-stamps from a [Timestamper] the caller supplies.
// What a signature carries is bounded (256 certificates, 256 revocation lists,
// 256 OCSP responses, 32 MiB). When any of it cannot be read or is over a
// bound, revocation is reported as unknown unless a revocation is found. None
// of that data is signed, so anyone who handles the file can add to it and
// make a good signature Indeterminate, its time-stamps failing with it: a
// long-term signature whose certificate has since expired or been revoked
// then cannot be shown valid. See VerifyOptions.AllowUnknownRevocation.
// Anchors are either VerifyOptions.Roots or the services of the EU Trusted
// Lists of package ades/trustlist. Paths, revocation and time-stamps are
// checked by packages pkix/validate and tsp.
//
// # Proofs of existence
//
// A signature is judged at the earliest time it is proven to have existed: that
// of a time-stamp over it that passed, or of a proof the caller vouches for,
// and otherwise the time of verification. A certificate revoked after that
// time does not make the signature fail, whatever the reason of the
// revocation (EN 319 102-1 section 5.5.4). A time-stamp that does not pass,
// for example one over other data, is set aside: it proves nothing, and the
// signature is judged without it.
//
// # Verdicts
//
// Verification answers several questions apart: is the signature sound
// (integrity), does it name the certificate that made it, does that
// certificate chain to a trust anchor, was it revoked, and do the time-stamps
// hold. [Indication] sums them up. Missing information is Indeterminate, never
// TotalPassed.
//
// # Using a result
//
// A nil error says that each signature is sound and its signer trusted. It
// does not say that any signature signs the content that matters to you:
//
//   - Ask [XAdESSignature.Covers] about an element, or read what was signed
//     from the Element or Data of a reference. A file of a package is signed
//     only when a valid entry of a Manifest or a reference of SignedInfo names
//     it; a part that nobody lists is unsigned. Only the Manifest elements that
//     a reference of SignedInfo signs, itself or as children of a signed
//     Object, are looked at.
//   - Do not read signed values again from the raw bytes, with this or another
//     parser: content can be put inside a Signature element without breaking
//     it. [xmldsig.Element.Contains] is not a test of what is signed.
//   - A Resolver is given URIs chosen by whoever made the document, before any
//     question of trust is decided. Map them only to the entries of the
//     package, open no files or connections for them, and bound what you
//     return, as your Transforms should bound their output.
//   - No extended key usage is asked of the signer: any certificate under Roots
//     with a key usage that allows signing passes, that of a TLS server
//     included. Give Roots that are meant for document signing. Anchors taken
//     from an operating system lose the restrictions it puts on each.
//   - Proofs are believed as they are: give only evidence of your own, never a
//     date from the document.
//   - With Trusted Lists, look at Used and Expired of each list's Outcome: an
//     expired national list is still used, so fetch lists over a channel that
//     cannot hand you an old one.
//
// # What is not checked
//
// XAdES time-stamps on data objects, counter-signatures, the contents of a
// signature policy, attribute certificates, the distributed form of the XAdES
// archive time-stamp and the CMS archive time-stamps before version 3 are not
// evaluated.
package ades

import (
	"context"
	"crypto"
	"crypto/x509"
	"strconv"
	"time"

	"recursiveai.org/go/onecrypto/ades/trustlist"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/stdpolicy"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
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
//
// RevocationDataNotYetObtained, TRY_LATER, is also what a signer whose
// certificate is on hold gets (section 5.2.6.4 step 2 c): Revocation then says
// RevocationRevoked, and the error says so.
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
	NotYetValid                  SubIndication = "NOT_YET_VALID"
	SignaturePolicyNotAvailable  SubIndication = "SIGNATURE_POLICY_NOT_AVAILABLE"
)

// ValidationProcess is which of the validation processes of EN 319 102-1 is
// run.
type ValidationProcess uint8

// The processes.
const (
	// ProcessAutomatic uses what the signature carries: it is
	// ProcessLongTerm, which comes to the others for a signature with fewer
	// time-stamps.
	ProcessAutomatic ValidationProcess = iota
	// ProcessBasic judges at the time of verification: time-stamps and proofs
	// of existence are not used (section 5.3).
	ProcessBasic
	// ProcessWithTime also uses signature time-stamps and proofs of existence
	// (section 5.5).
	ProcessWithTime
	// ProcessLongTerm also uses archive time-stamps (section 5.6).
	ProcessLongTerm
)

// Qualification is what a signature is under Regulation (EU) 910/2014,
// decided from EU Trusted Lists (ETSI TS 119 615). The empty value means that
// none were given.
type Qualification string

// The qualifications. AdES is an advanced signature, QC one made with a
// qualified certificate, and QES a qualified signature, made with a qualified
// certificate on a qualified device; a seal is that of a legal person.
const (
	QES                        Qualification = "QES"
	AdESQC                     Qualification = "AdES-QC"
	AdES                       Qualification = "AdES"
	QESeal                     Qualification = "QESeal"
	AdESealQC                  Qualification = "AdESeal-QC"
	AdESeal                    Qualification = "AdESeal"
	QualificationNotValid      Qualification = "not-valid"
	QualificationIndeterminate Qualification = "indeterminate"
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
	// ChainRevocationUnknown is a chain that holds in all but a required
	// revocation status.
	ChainRevocationUnknown = cms.ChainRevocationUnknown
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
// Roots or TrustedLists.
type VerifyOptions struct {
	// Roots are the trust anchors, for signers and for time-stamping
	// authorities.
	Roots []*x509.Certificate
	// PKIXRoots is Roots in the form that also holds keys crypto/x509 cannot;
	// set one of the two.
	PKIXRoots []*pkix.Certificate
	// TrustedLists, when not nil, is the only source of trust, in place of
	// Roots: certificates chain to the services that were granted at the time
	// judged, and each signature is given a Qualification. Time-stamping
	// authorities chain to certification or time-stamping services.
	TrustedLists *trustlist.Set
	// Certificates are untrusted certificates that may be the signer's or
	// complete a path, besides those in the signature.
	Certificates []*x509.Certificate
	// PKIXCertificates is Certificates in the other form; set one of them.
	PKIXCertificates []*pkix.Certificate
	// CRLs and OCSP are revocation data. These, Certificates and Roots are
	// taken in before anything the signature carries, and do not share its
	// bounds (up to 4096 of each kind, 256 MiB together). An entry that cannot
	// be taken in is an error of the call: no signature is judged without it.
	CRLs []*pkix.CRL
	OCSP []*pkix.OCSPBasicResponse
	// Time is the instant of verification. Zero means now. A signature with a
	// trusted time-stamp is judged at the time-stamp's time.
	Time time.Time
	// Revocation says which certificates of a path must have a known status.
	// The zero value, validate.RequireAll, asks it of every certificate below
	// the anchor. A signature that only misses that is Indeterminate with
	// TRY_LATER and Chain ChainRevocationUnknown, and its error matches
	// validate.ErrRevocationUnknown.
	Revocation validate.Scope
	// AllowUnknownRevocation accepts a path for which the revocation status
	// cannot be established. The result still says RevocationUnknown. A
	// certificate known to be revoked is refused all the same, and so is a path
	// when a work limit stopped the reading of revocation data. It does not
	// cover data the caller supplied that could not be read: that may revoke.
	//
	// Data a signature carries that cannot be parsed, or is over a bound on what
	// is taken from a signature, proves nothing: whoever wrote it could have left
	// it out. It makes revocation unknown, whatever other data shows, and it is
	// not signed: anyone who can change the file can add it without breaking the
	// signature. Without this option the signature is then Indeterminate and its
	// time-stamps prove nothing; with it, the signature passes although not all
	// revocation data was read. A list or response that cannot be processed, such
	// as one with a critical extension or a signature algorithm that is not
	// supported, fails whoever supplied it (see validate.Revocation.Unread). One
	// that nobody entitled to answer signed, or that is not current, is no
	// evidence.
	AllowUnknownRevocation bool
	// Policy judges algorithms and keys. Nil means policy.Standard.
	Policy *policy.Policy

	// Resolver reads the content of external references. A signature over data
	// in its own document never asks it, so a nil error does not say that the
	// caller's file was signed. To check that, look in the References of each
	// signature relied on for one with External set and the file's URI, and
	// have the resolver return that file for that URI, as the example of
	// [VerifyXAdES] with an external file does.
	Resolver xmldsig.Resolver
	// Transforms implements further transforms, as in
	// [xmldsig.VerifyOptions].
	Transforms map[string]xmldsig.TransformFunc
	// AllowBrokenManifests accepts a signature with a signed ds:Manifest in
	// which a reference does not check out, or cannot be read for want of a
	// Resolver or a transform. By default such a signature does not pass:
	// package formats such as OOXML sign all their content through a Manifest.
	// XML Signature 1.1 section 5.1 leaves the judgement to the application;
	// with this set, look at the Valid field of each entry of
	// Signature.Manifests.
	AllowBrokenManifests bool
	// Limits bounds the XML reader.
	Limits xmldsig.Limits

	// Process is the validation process of EN 319 102-1.
	Process ValidationProcess
	// Proofs are times at which the caller knows the signatures existed, for
	// example from an archive of its own. They are believed as they are: give
	// only what is proven to the caller, never a time the signer claims.
	Proofs []time.Time
	// KnownPolicies, when not nil, are the identifiers of the signature
	// policies the caller holds. A signature naming another is Indeterminate.
	// The contents of policies are not evaluated.
	KnownPolicies []string
	// RequireSigningTime refuses a signature without a signed signing time.
	RequireSigningTime bool
	// AllowUnreferencedCertificate accepts a signature that signs no reference
	// to its certificate, and takes the certificate from KeyInfo. Anyone can
	// then swap in another certificate for the same key, so the signature does
	// not say which of them the signer meant.
	AllowUnreferencedCertificate bool
	// ClockSkew is how far the clocks of time-stamping authorities and issuers
	// may be from the caller's. Zero means five minutes, negative none.
	ClockSkew time.Duration
	// MaxTimestamps is the most time-stamps of one signature. Zero means 32.
	MaxTimestamps int
	// AllowAnyKeyUsage accepts a signer whose certificate has a key usage
	// extension that allows neither signatures nor content commitment (RFC
	// 5280 section 4.2.1.3).
	AllowAnyKeyUsage bool

	// Container bounds what is read of an ASiC container.
	Container ASiCLimits
	// AllowUncoveredFiles accepts a container that holds data files no
	// signature covers; they are still listed in ASiCResult.Uncovered. Beside
	// signatures that includes files under a time-stamp alone. A container
	// without a signature it does not accept.
	AllowUncoveredFiles bool
	// AllowTimestampOnlyFiles accepts data files that are under a time-stamp
	// alone, which anyone can make: beside signatures, and in a container that
	// has no signature at all. Such a container is what is left when the
	// signatures are stripped from a signed and time-stamped one, so set this
	// only where nobody having signed is acceptable. The files are still listed
	// in ASiCResult.TimestampOnly, and beside signatures in Uncovered too.
	AllowTimestampOnlyFiles bool

	// budget bounds the path validations of one document together. It is made
	// for each call.
	budget *validate.Budget
}

func (o *VerifyOptions) skew() time.Duration {
	switch {
	case o.ClockSkew < 0:
		return 0
	case o.ClockSkew == 0:
		return 5 * time.Minute
	}
	return o.ClockSkew
}

func (o *VerifyOptions) clone() VerifyOptions {
	var c VerifyOptions
	if o != nil {
		c = *o
	}
	if c.Policy == nil {
		c.Policy = stdpolicy.Get()
	}
	if c.Time.IsZero() {
		c.Time = time.Now()
	}
	if c.budget == nil {
		c.budget = validate.NewBudget(0, 0)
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
	// ErrNoSignatures is returned for a document without a signature: nobody
	// is shown to have signed it, whatever its time-stamps say. It matches
	// onecrypto.ErrFormat.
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
