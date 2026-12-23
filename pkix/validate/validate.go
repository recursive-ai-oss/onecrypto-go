// Package validate builds certification paths and validates them by RFC 5280
// section 6, with revocation from CRLs (RFC 5280 6.3) and OCSP responses
// (RFC 6960). It has its own path builder, and trusts only the anchors it is
// given: a caller who wants the operating system's roots among them asks
// [SystemAnchors] for them.
//
// The answer is a pure function of the certificates, revocation data, options
// and reference time given: nothing is fetched and no file is read. A program
// that can fetch missing data passes a [Source] to [ValidateContext].
//
// Revocation data that was supplied and could not be read, because a work limit
// was reached, its signature algorithm cannot be checked or is refused by the
// policy, or it holds something that is not processed, is never passed over:
// unless a revocation was found, the status is unknown and the verdict is not
// Valid, whatever [Options.Revocation] and [Options.AllowUnknownRevocation]
// say.
//
// Reading a revocation list allocates many times its size, about forty for a
// long one, so bound the size of lists taken from elsewhere.
//
// A certificate on hold (RFC 5280 5.3.1) is released by a removeFromCRL entry
// in a delta list, or by a later complete list that no longer has it. Such a
// list must be current, signed with the key that signed the list with the hold,
// have no issuing distribution point or the same one, and be newer by
// thisUpdate and by number. A hold in force at Options.Time is not ended by a
// complete list issued after that time. No list releases any other revocation,
// and neither releases a hold that an OCSP response reports.
//
// As RFC 5280 6.3.3 (f) permits, any certificate under the path's anchor that
// has a CA's name, and cRLSign or no key usage, may sign that CA's lists.
//
// The result is a [Report]. Chain, usage and revocation are separate answers:
// a certificate whose revocation status is not known is reported as unknown,
// never as good, whether or not the caller required it.
package validate

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"slices"
	"strconv"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

// Anchor is something trusted: a certificate, or a bare name and key
// (RFC 5280 6.1.1 (d)).
type Anchor struct {
	// Certificate is the trusted certificate. When nil, Name and PublicKey are
	// the anchor. Where it is the certificate being validated, supply its
	// issuer's certificate too. Revocation data that says it is revoked and
	// that no key at hand can read, whoever wrote it, leaves its status
	// unknown and the certificate refused as undecided.
	Certificate *pkix.Certificate
	Name        pkix.Name
	PublicKey   pkix.PublicKeyInfo
	// IssueWithoutCA lets a certificate that is not a CA certificate issue
	// certificates below it: one whose basic constraints say cA false, or a
	// version 3 one without them. Without it such an anchor is trusted for
	// itself only, so that a pinned server or time-stamping certificate does
	// not become an authority. An anchor given as a name and key always
	// issues (RFC 5937).
	IssueWithoutCA bool
}

// Anchors returns one anchor for each certificate. Nil entries are skipped.
func Anchors(certs ...*pkix.Certificate) []Anchor {
	var out []Anchor
	for _, c := range certs {
		if c != nil {
			out = append(out, Anchor{Certificate: c})
		}
	}
	return out
}

// Scope says which certificates of a path must have a known revocation status.
// The zero value is RequireAll.
type Scope int

// The scopes. Data that is supplied is used for every certificate whatever the
// scope, and a path that cannot read it does not hide a revocation of the
// target that the path to another anchor shows.
const (
	// RequireAll requires it for every certificate below the anchor.
	RequireAll Scope = iota
	// RequireEndEntity requires it for the target.
	RequireEndEntity
	// RequireNone requires no revocation data. A status that is not known is
	// still reported as unknown.
	RequireNone
)

// The errors callers test for with errors.Is. Verification in packages cms,
// xmldsig, ades and tsp returns errors that match the same values. Both match
// onecrypto.ErrPolicy.
var (
	// ErrRevocationUnknown means that nothing was found wrong, but a revocation
	// status that was required could not be established: there was no data, or
	// data that was supplied could not be read. It is never matched when a
	// signature is wrong, a signer is not trusted or a certificate is revoked,
	// so a program may show the result as signed but not checked. Options.
	// AllowUnknownRevocation accepts the case where there was no data.
	ErrRevocationUnknown = errs.New(errs.ErrPolicy, "validate: the revocation status is not known: supply CRLs or OCSP responses, or set AllowUnknownRevocation")
	// ErrNoTrustAnchors means that trust was to be decided and nothing was
	// named to be trusted.
	ErrNoTrustAnchors = errs.New(errs.ErrPolicy, "validate: no trust anchors: set Anchors or Roots, or SignatureOnly to check signatures without trust")
)

// ChainStatus says whether a signer's certificate is trusted, in the results of
// packages cms, xmldsig and ades. The zero value claims nothing.
type ChainStatus uint8

// The chain statuses.
const (
	// ChainNotChecked means trust was not asked about.
	ChainNotChecked ChainStatus = iota
	// ChainUntrusted means no acceptable path to a root was found.
	ChainUntrusted
	// ChainUnknown means the question could not be decided.
	ChainUnknown
	// ChainTrusted means the certificate chains to one of the roots and the
	// revocation status asked for is known, or unknown ones were allowed. It
	// does not by itself say the certificate is unrevoked: see
	// RevocationStatus.
	ChainTrusted
	// ChainRevocationUnknown means the certificate chains to one of the roots
	// and nothing else is wrong, but a revocation status that was required is
	// not known. The signer is not trusted: see ErrRevocationUnknown.
	ChainRevocationUnknown
)

// String returns a short lower-case name.
func (s ChainStatus) String() string {
	switch s {
	case ChainUntrusted:
		return "untrusted"
	case ChainUnknown:
		return "unknown"
	case ChainTrusted:
		return "trusted"
	case ChainRevocationUnknown:
		return "revocation unknown"
	}
	return "not checked"
}

// Freshness says which revocation data may show a certificate unrevoked. A
// revocation counts whatever the age of the data that reports it, except that
// a hold reported by data that is not accepted does not.
type Freshness int

// The freshness rules.
const (
	// FreshnessCurrent accepts data that is current at DataTime, and with
	// PastTime only when it was also issued at or after Time.
	FreshnessCurrent Freshness = iota
	// FreshnessSinceTime accepts data that is current at DataTime, or was
	// issued at or after Time and so speaks for that instant.
	FreshnessSinceTime
	// FreshnessAny accepts data of any age. It asks what the data says, not
	// what is true now, as when checking what a long-term signature holds.
	FreshnessAny
)

// WebPKI adds the rules for TLS server certificates.
type WebPKI struct {
	// Baseline applies rules of the CA/Browser Forum Baseline Requirements to
	// keys, the subject alternative name and the target's usage.
	Baseline bool
	// ServerAuth requires every extended key usage in the chain to allow TLS
	// server authentication.
	ServerAuth bool
	// CommonNameInSAN requires a common name of the target to repeat an entry
	// of its subject alternative name.
	CommonNameInSAN bool
}

// Limits bounds the work of one validation, nested validations of revocation
// signers included. A zero field means the default given beside it.
// MaxSignatures, MaxSearchSteps, MaxSigners, MaxPaths and MaxRevocationData
// are counted separately for work on the embedded revocation data, so that it
// cannot spend what the caller's own data needs.
type Limits struct {
	MaxPathLength     int // certificates in a path, anchor included. Default 16.
	MaxCandidates     int // issuers tried for one certificate. Default 64.
	MaxSearchSteps    int // steps of path building; each also allows 64 comparisons of revocation data with certificates. Default 20000.
	MaxSignatures     int // signature checks; signed data counts once more for every 256 KiB. Default 1024.
	MaxSigners        int // validations of revocation signers. Default 256.
	MaxPaths          int // complete paths validated. Default 32.
	MaxPolicyNodes    int // nodes of the policy graph. Default 4000.
	MaxNameChecks     int // comparisons of names with constraints per path. Default 2000000.
	MaxRevocationData int // verified CRLs and responses about one certificate. Default 64.
	MaxSourceRounds   int // rounds of asking a Source. Default 8.
}

func (l Limits) withDefaults() Limits {
	def := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&l.MaxPathLength, 16)
	def(&l.MaxCandidates, 64)
	def(&l.MaxSearchSteps, 20000)
	def(&l.MaxSignatures, 1024)
	def(&l.MaxSigners, 256)
	def(&l.MaxPaths, 32)
	def(&l.MaxPolicyNodes, 4000)
	def(&l.MaxNameChecks, 2000000)
	def(&l.MaxRevocationData, 64)
	def(&l.MaxSourceRounds, 8)
	return l
}

// Budget bounds the signature checks and search steps of several validations
// together, such as those of every signer of one message, whose number the
// sender chooses. They also share what they have checked. As in Limits, work
// for the caller's data and for embedded data is counted apart. A Budget
// belongs to validations run one after another: it is not safe for concurrent
// use.
type Budget struct {
	signatures, steps int
	spent             [2]work
	signatureCache    map[sharedSigKey]sigResult
	nodes             map[*pkix.Certificate]*node
	memo              *memo
}

// NewBudget returns a budget of this many signature checks and search steps.
// Zero or less means 2048 and 20000.
func NewBudget(signatures, steps int) *Budget {
	if signatures <= 0 {
		signatures = 2048
	}
	if steps <= 0 {
		steps = 20000
	}
	return &Budget{signatures: signatures, steps: steps, signatureCache: map[sharedSigKey]sigResult{}, nodes: map[*pkix.Certificate]*node{}, memo: newMemo()}
}

// Options says what to trust and what to ask. The zero value trusts nothing,
// so every validation with it fails.
type Options struct {
	// Anchors are the only things that confer trust.
	Anchors []Anchor
	// Intermediates are untrusted certificates that may complete a path.
	Intermediates []*pkix.Certificate
	// Time is the instant at which validity and algorithms are judged. Zero
	// means now.
	Time time.Time

	// CRLs and OCSP are the revocation data the caller supplies.
	CRLs []*pkix.CRL
	OCSP []*pkix.OCSPBasicResponse
	// EmbeddedCRLs and EmbeddedOCSP are revocation data that came with what
	// is being verified, a signed message or document, where anyone who
	// handles it may have added to it. They are judged like CRLs and OCSP, but
	// with work and size limits of their own, so that nothing put there can
	// keep the caller's data from being read.
	EmbeddedCRLs []*pkix.CRL
	EmbeddedOCSP []*pkix.OCSPBasicResponse
	// Revocation says which certificates must have a known status. The zero
	// value, RequireAll, asks it of every certificate below the anchor.
	Revocation Scope
	// AllowUnknownRevocation accepts a path although a status that Revocation
	// requires is unknown, when there was no data to settle it. It never
	// accepts a status left unknown because supplied data was not read: see
	// Revocation.Unread. The report still says unknown.
	//
	// Data can be readable under one anchor and not another. When a path is
	// valid and data was supplied, paths to the other anchors are tried before
	// it is accepted if the target's status is unknown, or if it is good and
	// some supplied data says the target is revoked: a revocation that any of
	// them shows is reported. A status that stays unknown is not accepted if
	// data about the target was not read on one of them, or if a limit stopped
	// that search, whatever a path that is not valid shows: the verdict is
	// Indeterminate, and the error matches ErrRevocationUnknown. A valid path
	// that shows the target unrevoked stands, unless data says it is revoked
	// and either data about it was not read on another path or a limit stopped
	// the search.
	AllowUnknownRevocation bool
	// DataTime is the instant at which revocation data must be current. Zero
	// means Time.
	DataTime time.Time
	// PastTime judges Time with data collected at DataTime: a revocation dated
	// after Time counts only when its reason is key or CA compromise,
	// attribute authority compromise or unspecified. Without it a revoked
	// certificate is revoked whatever the date.
	PastTime bool
	// PastTimeAllReasons makes PastTime set aside every revocation dated after
	// Time, whatever its reason, as EN 319 102-1 5.5.4 does for a signature
	// proven to be older than the revocation. Set it only when Time is proven,
	// for example by a time-stamp, and not merely claimed.
	PastTimeAllReasons bool
	// Freshness says which revocation data may show a certificate unrevoked.
	// The zero value wants data that is current at DataTime.
	Freshness Freshness
	// ClockSkew is how far the clock of an issuer of revocation data may be
	// from the caller's when the data is judged current. Default none.
	ClockSkew time.Duration
	// OCSPMaxAge is how old an OCSP response without nextUpdate may be.
	// Default seven days.
	OCSPMaxAge time.Duration
	// TrustedResponders sign OCSP responses for any issuer.
	TrustedResponders []*pkix.Certificate

	// LenientStructure skips the rules of RFC 5280 section 4 on how
	// certificates and revocation lists are written, keeping the checks that
	// section 6 needs.
	LenientStructure bool
	// StrictAnchor holds anchor certificates to those rules as well. Without
	// it an anchor is a name and a key (RFC 5937 2).
	StrictAnchor bool
	// IgnoreAnchorNameConstraints and IgnoreAnchorValidity drop what is
	// otherwise applied from an anchor certificate.
	IgnoreAnchorNameConstraints bool
	IgnoreAnchorValidity        bool
	// AnchorPolicyConstraints applies the policy extensions of an anchor
	// certificate (RFC 5937 3).
	AnchorPolicyConstraints bool
	// MaxIntermediates, when not nil, is the most intermediates that are not
	// self-issued.
	MaxIntermediates *int

	// KeyUsage lists bits the target's key usage extension, if present, must
	// all have.
	KeyUsage x509.KeyUsage
	// ExtKeyUsage is a purpose every extended key usage extension in the path
	// below the anchor must allow.
	ExtKeyUsage asn1.ObjectIdentifier
	// InitialPolicies and the three flags are the inputs of RFC 5280 6.1.1 (c)
	// to (g). No policies means any policy.
	InitialPolicies      []asn1.ObjectIdentifier
	ExplicitPolicy       bool
	InhibitPolicyMapping bool
	InhibitAnyPolicy     bool

	// Policy judges algorithms and keys. Nil means policy.Standard. SHA-1
	// signatures on certificates and revocation data are refused from 2017
	// unless the policy's SHA-1 rule accepts existing data with no cut-off.
	Policy *policy.Policy

	// ServerName, a DNS name or IP address, must match the target's subject
	// alternative name (RFC 9525). The common name is never used.
	ServerName string
	// WebPKI, when not nil, applies the rules for TLS server certificates.
	WebPKI *WebPKI

	Limits Limits
	// Budget, when not nil, is shared with other validations and bounds them
	// together, in addition to Limits.
	Budget *Budget
}

// Rule names what a finding is about.
type Rule string

// The rules.
const (
	RulePathBuilding      Rule = "path-building"
	RulePathLength        Rule = "path-length"
	RuleSignature         Rule = "signature"
	RuleValidity          Rule = "validity"
	RuleIssuerName        Rule = "issuer-name"
	RuleNameConstraints   Rule = "name-constraints"
	RulePolicy            Rule = "policy"
	RuleBasicConstraints  Rule = "basic-constraints"
	RuleKeyUsage          Rule = "key-usage"
	RuleExtKeyUsage       Rule = "extended-key-usage"
	RuleCriticalExtension Rule = "critical-extension"
	RuleStructure         Rule = "structure"
	RuleAlgorithm         Rule = "algorithm"
	RuleTrustAnchor       Rule = "trust-anchor"
	RuleRevocation        Rule = "revocation"
	RuleHostName          Rule = "host-name"
	RuleProfile           Rule = "profile"
	RuleLimit             Rule = "limit"
)

// Outcome is how a rule went. Rules that passed have no finding.
type Outcome int

// The outcomes, mildest first.
const (
	// Warned means accepted but considered weak or unusual.
	Warned Outcome = iota + 1
	// Undecided means the rule could not be checked. It keeps the path from
	// being accepted.
	Undecided
	// Failed means the rule is broken.
	Failed
)

// String returns "warning", "undecided" or "failed".
func (o Outcome) String() string {
	switch o {
	case Warned:
		return "warning"
	case Undecided:
		return "undecided"
	case Failed:
		return "failed"
	}
	return "passed"
}

// Finding is one rule that did not simply pass.
type Finding struct {
	Rule    Rule
	Outcome Outcome
	// Position is the certificate's place in Report.Chain, the target being 0,
	// or -1 when the finding is about no single certificate.
	Position int
	Reason   string
	// Reference is the clause the rule comes from.
	Reference string
}

func (f Finding) String() string {
	s := string(f.Rule) + " " + f.Outcome.String()
	if f.Position >= 0 {
		s += " at certificate " + strconv.Itoa(f.Position)
	}
	return s + ": " + f.Reason + " (" + f.Reference + ")"
}

// Verdict is the answer to a question about a path. The zero value is Invalid.
type Verdict int

// The verdicts.
const (
	Invalid Verdict = iota
	// Indeterminate means something needed could not be established.
	Indeterminate
	Valid
)

// String returns "invalid", "indeterminate" or "valid".
func (v Verdict) String() string {
	switch v {
	case Valid:
		return "valid"
	case Indeterminate:
		return "indeterminate"
	}
	return "invalid"
}

// RevocationStatus is what is known about the revocation of a certificate.
type RevocationStatus uint8

// The statuses. The zero value is RevocationUnknown.
const (
	RevocationUnknown RevocationStatus = iota
	RevocationGood
	RevocationRevoked
)

// String returns "unknown", "good" or "revoked".
func (s RevocationStatus) String() string {
	switch s {
	case RevocationGood:
		return "good"
	case RevocationRevoked:
		return "revoked"
	}
	return "unknown"
}

// Revocation is the revocation answer for one certificate.
type Revocation struct {
	Status RevocationStatus
	// At and Reason are set for a revoked certificate; Reason when HasReason.
	At        time.Time
	Reason    pkix.RevocationReason
	HasReason bool
	// Notes says why data was not used or what stale data said.
	Notes []string
	// CRLs and OCSP are the data that settled the status, and Signers the
	// certificates, other than the issuer's, that signed those lists.
	CRLs    []*pkix.CRL
	OCSP    []*pkix.OCSPBasicResponse
	Signers []*pkix.Certificate

	// Unread says why supplied data about the certificate was not read, and
	// LimitReached that a work or size limit left some of it unread. Either
	// keeps a status that is not Revoked at RevocationUnknown, and such an unknown is
	// not the ordinary one of having no data: the data that was passed over
	// may have revoked the certificate, so it must never be accepted as if
	// there had been none.
	Unread       string
	LimitReached bool
	// ResponderUnchecked means Good rests on a delegated OCSP responder whose
	// own revocation status nothing showed (RFC 6960 4.2.2.2.1 leaves that to
	// local policy).
	ResponderUnchecked bool
	// BadSignature means the status is unknown and the response given to
	// [CheckOCSP] carries a signature that does not verify under a responder
	// otherwise entitled to answer. Only CheckOCSP sets it: in path validation
	// such a response is no evidence.
	BadSignature bool
	// compromised means a revocation found names a compromise.
	compromised bool
}

// Certificate is one member of a path.
type Certificate struct {
	// Certificate is nil for an anchor given as a name and key.
	Certificate *pkix.Certificate
	Anchor      bool
	// Revocation is not looked up for an anchor above the target. A target
	// that is itself an anchor is looked up in the data supplied.
	Revocation Revocation
}

// Rejected is a candidate issuer that could not be used.
type Rejected struct {
	Candidate *pkix.Certificate
	Reason    string
}

// Report is the result of a validation.
type Report struct {
	// Verdict is the answer with everything asked for counted in.
	Verdict Verdict
	// ChainVerdict is about the path itself, without revocation and without
	// the usage, host name and profile rules; UsageVerdict is about those.
	ChainVerdict Verdict
	UsageVerdict Verdict
	// Revocation is the worst status of the certificates below the anchor:
	// revoked, else unknown, else good. Unknown when there is no path. For a
	// target that is itself an anchor it is what the supplied data says.
	Revocation RevocationStatus
	// Chain is the accepted path, or else the one that got furthest, target
	// first and anchor last. It is empty when no path reaches an anchor.
	Chain []Certificate
	// Findings are the warnings and failures of that path, or of path
	// building.
	Findings []Finding
	// LimitReached means a work limit stopped the search, so that a missing
	// path is not proof that none exists, nor a status left unknown proof that
	// no path settles it.
	LimitReached bool
	// Policies is the authorities-constrained policy set of the path
	// (RFC 5280 6.1.6), sorted, and ExplicitPolicy whether a policy was
	// required.
	Policies       []asn1.ObjectIdentifier
	ExplicitPolicy bool
	// Rejected, Unchained and IssuerLocations describe why building stopped:
	// candidates refused, certificates with no issuer at hand, and the
	// caIssuers addresses those name. Nothing is fetched from them, and they
	// come from the certificates, so guard any request made to them.
	Rejected        []Rejected
	Unchained       []*pkix.Certificate
	IssuerLocations []string
	// Time is the reference time used.
	Time time.Time
	// noAnchors records that nothing was given to be trusted.
	noAnchors bool
}

// RevocationEstablished reports whether every certificate below the anchor is
// known to be unrevoked.
func (r *Report) RevocationEstablished() bool { return r.Revocation == RevocationGood }

// Failed reports whether the rule kept the path from being accepted.
func (r *Report) Failed(rule Rule) bool {
	return r.Verdict != Valid && slices.ContainsFunc(r.Findings, func(f Finding) bool { return f.Rule == rule && f.Outcome != Warned })
}

// Err returns nil when the verdict is Valid, and otherwise an *Error.
func (r *Report) Err() error {
	if r != nil && r.Verdict == Valid {
		return nil
	}
	return &Error{Report: r}
}

// revocationOnly reports whether the path holds in everything but revocation
// statuses that could not be established.
func (r *Report) revocationOnly() bool {
	if r == nil || r.Verdict != Indeterminate || r.ChainVerdict != Valid || r.UsageVerdict != Valid || r.Revocation == RevocationRevoked {
		return false
	}
	return !slices.ContainsFunc(r.Findings, func(f Finding) bool { return f.Outcome != Warned && f.Rule != RuleRevocation })
}

// Error says why a path was not accepted. It matches onecrypto.ErrLimit when a
// limit left the answer open, onecrypto.ErrTampered when a signature is wrong,
// and otherwise onecrypto.ErrPolicy. It also matches ErrRevocationUnknown when
// a revocation status is all that is missing, and ErrNoTrustAnchors when no
// anchor was given.
type Error struct{ Report *Report }

func (e *Error) Error() string {
	if e.Report == nil {
		return "validate: not validated"
	}
	var parts []string
	for _, f := range e.Report.Findings {
		if f.Outcome != Warned && len(parts) < 3 {
			parts = append(parts, f.String())
		}
	}
	return "validate: certificate " + e.Report.Verdict.String() + ": " + strings.Join(parts, "; ")
}

// Is reports whether target is the category of the error.
func (e *Error) Is(target error) bool {
	switch {
	case target == ErrRevocationUnknown:
		return e.Report.revocationOnly()
	case target == ErrNoTrustAnchors:
		return e.Report != nil && e.Report.noAnchors
	case e.Report != nil && e.Report.LimitReached && e.Report.Verdict == Indeterminate:
		return target == errs.ErrLimit
	case e.Report != nil && e.Report.Failed(RuleSignature):
		return target == errs.ErrTampered
	}
	return target == errs.ErrPolicy
}

var errMissing = errs.New(errs.ErrFormat, "validate: no response, certificate or issuer")

// Source supplies data a validation is missing, for example by fetching it.
// What it returns is untrusted and judged like any other input.
type Source interface {
	// Issuers returns candidate issuer certificates of subject.
	Issuers(ctx context.Context, subject *pkix.Certificate) ([]*pkix.Certificate, error)
	// Revocation returns revocation data about subject, issued by issuer.
	// issuer is nil for an anchor given as a name and key.
	Revocation(ctx context.Context, subject, issuer *pkix.Certificate) ([]*pkix.CRL, []*pkix.OCSPBasicResponse, error)
}

// Validate builds a path from target to one of the anchors and validates it.
// The report is never nil. The error is nil only when the verdict is Valid,
// and is otherwise an *Error. A nil o is the zero value, which trusts nothing.
func Validate(target *pkix.Certificate, o *Options) (*Report, error) {
	var opts Options
	if o != nil {
		opts = *o
	}
	if opts.Time.IsZero() {
		opts.Time = time.Now()
	}
	if target == nil {
		r := &Report{Time: opts.Time, Findings: []Finding{{RulePathBuilding, Failed, -1, "no certificate", "RFC 5280 6.1"}}}
		return r, r.Err()
	}
	r := newEngine(opts).run(target)
	r.noAnchors = len(opts.Anchors) == 0
	return r, r.Err()
}

// ValidateContext is Validate with a source that is asked for missing issuers
// and revocation data while the path is not accepted, for at most
// Limits.MaxSourceRounds rounds. An error of the source ends the call, with
// the report of the last validation.
func ValidateContext(ctx context.Context, target *pkix.Certificate, o *Options, source Source) (*Report, error) {
	var opts Options
	if o != nil {
		opts = *o
	}
	if opts.Time.IsZero() {
		opts.Time = time.Now()
	}
	// The source adds to copies.
	opts.Intermediates = slices.Clone(opts.Intermediates)
	opts.CRLs = slices.Clone(opts.CRLs)
	opts.OCSP = slices.Clone(opts.OCSP)

	seen := map[string]bool{}
	for _, c := range opts.Intermediates {
		if c != nil {
			seen[string(c.Raw)] = true
		}
	}
	asked := map[string]bool{}
	limit := opts.Limits.withDefaults().MaxSourceRounds
	r, err := Validate(target, &opts)
	for round := 0; source != nil && target != nil && err != nil && round < limit; round++ {
		if e := ctx.Err(); e != nil {
			return r, e
		}
		added := false
		for _, c := range r.Unchained {
			if asked["i"+string(c.Raw)] {
				continue
			}
			asked["i"+string(c.Raw)] = true
			issuers, e := source.Issuers(ctx, c)
			if e != nil {
				return r, e
			}
			for _, i := range issuers {
				if i != nil && !seen[string(i.Raw)] && len(seen) < 1024 {
					seen[string(i.Raw)] = true
					opts.Intermediates = append(opts.Intermediates, i)
					added = true
				}
			}
		}
		for i := 0; i+1 < len(r.Chain); i++ {
			c := r.Chain[i].Certificate
			if r.Chain[i].Revocation.Status != RevocationUnknown || asked["r"+string(c.Raw)] {
				continue
			}
			asked["r"+string(c.Raw)] = true
			crls, responses, e := source.Revocation(ctx, c, r.Chain[i+1].Certificate)
			if e != nil {
				return r, e
			}
			opts.CRLs = append(opts.CRLs, crls...)
			opts.OCSP = append(opts.OCSP, responses...)
			added = added || len(crls)+len(responses) > 0
		}
		if !added {
			break
		}
		r, err = Validate(target, &opts)
	}
	return r, err
}
