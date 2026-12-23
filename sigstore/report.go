package sigstore

import (
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
)

// Check names one thing Verify establishes.
type Check string

// The checks, each reported in every Report.
const (
	// CheckSignature is the signature over the artifact or the envelope.
	CheckSignature Check = "artifact-signature"
	// CheckArtifact is that the signed content is about the artifact given.
	CheckArtifact Check = "artifact-digest"
	// CheckCertificate is the path from the signing certificate to an
	// authority of the trusted root at the time of signing, and its use for
	// code signing.
	CheckCertificate Check = "certificate"
	// CheckCertificateTimestamp is the signed certificate timestamp of a
	// certificate transparency log (RFC 6962).
	CheckCertificateTimestamp Check = "certificate-transparency"
	// CheckIdentity is that the signer is the one asked for.
	CheckIdentity Check = "identity"
	// CheckSigningTime is that signed evidence says when the signature was
	// made.
	CheckSigningTime Check = "signing-time"
	// CheckTimestamps is that every RFC 3161 time-stamp in the bundle holds.
	CheckTimestamps Check = "timestamps"
	// CheckLog is that the transparency log holds the entries: their signed
	// entry timestamps, inclusion proofs and checkpoints.
	CheckLog Check = "transparency-log"
	// CheckLogEntry is that each log entry records this signature, key and
	// content.
	CheckLogEntry Check = "log-entry"
)

var allChecks = []Check{CheckSignature, CheckArtifact, CheckCertificate, CheckCertificateTimestamp,
	CheckIdentity, CheckTimestamps, CheckLog, CheckLogEntry, CheckSigningTime}

// Status is the outcome of a check. The zero value is NotChecked.
type Status int

// The outcomes.
const (
	// NotChecked means nothing was established: the caller did not ask, the
	// bundle lacks the material, or an earlier failure made it impossible.
	NotChecked Status = iota
	// Passed means the check succeeded.
	Passed
	// Failed means the check failed.
	Failed
	// NotApplicable means this kind of bundle has nothing of the sort, such as
	// a certificate when the signer is a bare key.
	NotApplicable
)

// String returns "not-checked", "passed", "failed" or "not-applicable".
func (s Status) String() string {
	switch s {
	case Passed:
		return "passed"
	case Failed:
		return "failed"
	case NotApplicable:
		return "not-applicable"
	}
	return "not-checked"
}

// Result is the outcome of one check.
type Result struct {
	Check  Check
	Status Status
	// Reason says why the check did not pass.
	Reason string
	// Category is the onecrypto error category of a failure.
	Category error
}

// TimeSource says what vouches for a time of signing.
type TimeSource string

// The sources of time.
const (
	// FromLog is the integrated time under a log's signed entry timestamp.
	FromLog TimeSource = "transparency-log"
	// FromTimestamp is an RFC 3161 time-stamp over the signature.
	FromTimestamp TimeSource = "timestamp-authority"
)

// VerifiedTime is a time of signing that is vouched for.
type VerifiedTime struct {
	Time   time.Time
	Source TimeSource
}

// Report is what Verify found. Only when Err is nil is the signature to be
// relied on; Subject, Issuer and Times of a failed report describe the bundle
// as far as it was read and prove nothing.
type Report struct {
	// Results has one entry for every Check, in a fixed order, in which
	// CheckSigningTime comes last since it follows from others.
	Results []Result
	// Subject and Issuer are the identity in the signing certificate, empty
	// for a bare key.
	Subject, Issuer string
	// PayloadType is the type of the signed envelope, empty for a signature of
	// the artifact itself. PredicateType is what an in-toto statement says it
	// states about the artifact. Verification judges neither.
	PayloadType, PredicateType string
	// IdentityChecked is true when Subject and Issuer, or the key, matched
	// what the caller asked for. It is false under AllowAnyIdentity: the signature
	// is then by whoever the certificate names, which anyone with an account
	// at a trusted identity provider can be.
	IdentityChecked bool
	// Time is the time of signing, zero when none is vouched for. Times lists
	// all that were verified; the certificate is valid at each of them.
	Time  time.Time
	Times []VerifiedTime
}

func newReport() *Report {
	r := &Report{}
	for _, c := range allChecks {
		r.Results = append(r.Results, Result{Check: c})
	}
	return r
}

// Result returns the outcome of a check.
func (r *Report) Result(c Check) Result {
	for _, x := range r.Results {
		if x.Check == c {
			return x
		}
	}
	return Result{Check: c}
}

// set records an outcome. A failure is never overwritten.
func (r *Report) set(c Check, s Status, category error, reason string) {
	for i := range r.Results {
		if x := &r.Results[i]; x.Check == c && x.Status != Failed {
			x.Status, x.Category, x.Reason = s, category, reason
		}
	}
}

func (r *Report) pass(c Check) { r.set(c, Passed, nil, "") }

func (r *Report) fail(c Check, category error, reason string) { r.set(c, Failed, category, reason) }

func (r *Report) skip(c Check, reason string) { r.set(c, NotChecked, nil, reason) }

func (r *Report) notApplicable(c Check, reason string) { r.set(c, NotApplicable, nil, reason) }

// Err returns nil when no check failed, and otherwise an error matching the
// category of the first failure. A nil *Report has an error, and so has one
// that Verify did not make.
func (r *Report) Err() error {
	if r == nil || len(r.Results) == 0 {
		return errs.New(errs.ErrPolicy, "sigstore: nothing was verified")
	}
	var parts []string
	var category error
	for _, x := range r.Results {
		if x.Status != Failed {
			continue
		}
		if category == nil {
			category = x.Category
		}
		if len(parts) < 3 {
			parts = append(parts, string(x.Check)+": "+x.Reason)
		}
	}
	if category == nil {
		if r.Result(CheckSignature).Status != Passed || r.Result(CheckSigningTime).Status != Passed {
			return errs.New(errs.ErrPolicy, "sigstore: not verified")
		}
		return nil
	}
	return errs.New(category, "sigstore: not verified: "+strings.Join(parts, "; "))
}
