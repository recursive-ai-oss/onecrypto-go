package tsp

import (
	"bytes"
	"crypto/x509"
	"errors"
	"slices"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
	"recursiveai.org/go/onecrypto/policy"
)

// The rules of Verify.
const (
	RuleStatus         = "status"
	RuleToken          = "token"
	RuleImprint        = "message-imprint"
	RuleNonce          = "nonce"
	RulePolicyID       = "policy-id"
	RuleSingleSigner   = "single-signer"
	RuleSignature      = "signature"
	RuleCertificate    = "tsa-certificate"
	RuleExtKeyUsage    = "tsa-eku"
	RuleESSCertificate = "ess-cert-id"
	RuleTSAName        = "tsa-name"
	RuleTSAValidity    = "tsa-validity"
	RuleAlgorithm      = "algorithm"
	RuleTrust          = "trust"
)

// Finding is a rule that did not simply pass.
type Finding struct {
	Rule string
	// Warning is true when the token is accepted all the same.
	Warning   bool
	Reason    string
	Reference string
	// Category is the onecrypto error category of a failure.
	Category error
}

// Trust is what is known about the authority. The zero value is NotChecked.
type Trust int

// The trust statuses.
const (
	// NotChecked means only signatures were asked about.
	NotChecked Trust = iota
	// Trusted means a path to an anchor validates and nothing on it is
	// revoked.
	Trusted
	// TrustedUnrevokedUnknown means a path validates but revocation is not
	// established.
	TrustedUnrevokedUnknown
	// TrustUnknown means it could not be decided.
	TrustUnknown
	// Untrusted means no path validates.
	Untrusted
)

// String returns "not-checked", "passed", "warning", "unknown" or "failed".
func (t Trust) String() string {
	switch t {
	case Trusted:
		return "passed"
	case TrustedUnrevokedUnknown:
		return "warning"
	case TrustUnknown:
		return "unknown"
	case Untrusted:
		return "failed"
	}
	return "not-checked"
}

// VerifyOptions says what to trust. A nil *VerifyOptions trusts nothing.
type VerifyOptions struct {
	// Validate holds the anchors, intermediates, revocation data and policy.
	// Its Time, when set, is the instant algorithms are judged at; the
	// authority's path is always validated at the token's own time.
	Validate validate.Options
	// SignatureOnly checks the token's signature and decides no trust. Anyone
	// can make a certificate with the time-stamping purpose.
	SignatureOnly bool
	// Certificates are candidates for the authority's certificate when the
	// token carries none.
	Certificates []*pkix.Certificate
}

// Report is the result of Verify.
type Report struct {
	Info *Info
	// Signer is the authority's certificate, nil when none was found.
	Signer   *pkix.Certificate
	Findings []Finding
	Trust    Trust
	// Path is the validation of the authority's certificate, nil when not
	// done.
	Path *validate.Report
}

// Failed reports whether the rule failed.
func (r *Report) Failed(rule string) bool {
	return slices.ContainsFunc(r.Findings, func(f Finding) bool { return f.Rule == rule && !f.Warning })
}

func (r *Report) add(rule string, category error, reference, reason string) {
	r.Findings = append(r.Findings, Finding{Rule: rule, Reason: reason, Reference: reference, Category: category})
}

func (r *Report) warn(rule, reference, reason string) {
	r.Findings = append(r.Findings, Finding{Rule: rule, Warning: true, Reason: reason, Reference: reference})
}

// Err returns nil when no rule failed, and otherwise an error matching the
// category of the first failure.
func (r *Report) Err() error {
	var parts []string
	var category error
	for _, f := range r.Findings {
		if f.Warning {
			continue
		}
		if category == nil {
			category = f.Category
		}
		if len(parts) < 3 {
			parts = append(parts, f.Rule+": "+f.Reason+" ("+f.Reference+")")
		}
	}
	if category == nil {
		return nil
	}
	return errs.New(category, "tsp: time-stamp not accepted: "+strings.Join(parts, "; "))
}

// Verify checks a response, or a bare token, against the request that was
// sent. A request made with NewRequest, or parsed, says what was asked. The
// error is nil only when every rule passed, at most with warnings; without
// SignatureOnly that includes trust in the authority. Revocation that is not
// established is a warning unless Validate.Revocation requires it.
//
// The report is returned with the error whenever the response could be read.
func Verify(response []byte, request *Request, o *VerifyOptions) (*Report, error) {
	if request == nil {
		return nil, errs.New(errs.ErrFormat, "tsp: no request to verify against")
	}
	parsed, err := ParseResponse(response)
	if err != nil {
		return nil, err
	}
	return verify(parsed, request, o)
}

// VerifyToken checks a time-stamp token found on its own, as in a signature.
// It applies the rules of Verify except those that need the request, so it
// does not say what the token is over: the caller must compare the digest of
// its data with Report.Info.Digest under Report.Info.HashAlgorithm, or the
// token proves nothing about that data.
func VerifyToken(token []byte, o *VerifyOptions) (*Report, error) {
	parsed, err := ParseResponse(token)
	if err != nil {
		return nil, err
	}
	if !parsed.Bare {
		return nil, malformed("time-stamp token")
	}
	return verify(parsed, nil, o)
}

// verify judges a parsed response; a nil request means a token on its own.
func verify(parsed *Response, request *Request, o *VerifyOptions) (*Report, error) {
	var opts VerifyOptions
	if o != nil {
		opts = *o
	}
	r := &Report{Info: parsed.Info}
	done := func() (*Report, error) { return r, r.Err() }

	switch {
	case parsed.Bare:
		if request == nil {
			break
		}
		r.warn(RuleStatus, "RFC 3161 2.4.2", "a token without a response")
	case parsed.Status == GrantedWithMods:
		r.warn(RuleStatus, "RFC 3161 2.4.2", "granted with modifications")
	case parsed.Status != Granted:
		r.add(RuleStatus, errs.ErrPolicy, "RFC 3161 2.4.2",
			"the authority answered "+parsed.Status.String()+" "+strings.Join(parsed.Failures.Names(), ","))
		return done()
	}
	if parsed.Token == nil {
		r.add(RuleToken, errs.ErrFormat, "RFC 3161 2.4.2", "no token")
		return done()
	}
	info := parsed.Info

	at := opts.Validate.Time
	if at.IsZero() {
		at = info.Time
	}
	if request != nil && (!info.HashAlgorithm.Algorithm.Equal(request.HashAlgorithm.Algorithm) || !bytes.Equal(info.Digest, request.Digest)) {
		r.add(RuleImprint, errs.ErrTampered, "RFC 3161 2.4.2", "the token is for other data")
	}
	if h := hashOf(info.HashAlgorithm); h == 0 {
		r.add(RuleAlgorithm, errs.ErrUnsupported, "RFC 3161 2.4.1", "the imprint hash is not known")
	} else {
		if len(info.Digest) != h.Size() {
			r.add(RuleImprint, errs.ErrFormat, "RFC 3161 2.4.1", "the imprint has the wrong length")
		}
		switch d := opts.Validate.Policy.Check(policy.HashAlgorithm(h), policy.Verify, at); d.Verdict {
		case policy.Rejected:
			r.add(RuleAlgorithm, errs.ErrPolicy, d.Reference, d.Reason)
		case policy.Flagged:
			r.warn(RuleAlgorithm, d.Reference, d.Reason)
		}
	}
	switch {
	case request == nil:
	case request.Nonce == nil && info.Nonce != nil:
		r.warn(RuleNonce, "RFC 3161 2.4.2", "a nonce that was not asked for")
	case request.Nonce != nil && (info.Nonce == nil || info.Nonce.Cmp(request.Nonce) != 0):
		r.add(RuleNonce, errs.ErrTampered, "RFC 3161 2.4.2", "the nonce is not echoed")
	}
	if request != nil && request.Policy != nil && !request.Policy.Equal(info.Policy) {
		r.add(RulePolicyID, errs.ErrPolicy, "RFC 3161 2.4.2", "not the policy asked for")
	}

	var limits policy.Limits
	if opts.Validate.Policy != nil {
		limits = opts.Validate.Policy.Limits
	}
	sd, err := cms.ParseSignedData(parsed.Token, limits)
	if err != nil {
		return nil, err
	}
	if len(sd.Signers) != 1 {
		r.add(RuleSingleSigner, errs.ErrFormat, "RFC 3161 2.4.2", "a token has exactly one signer")
		return done()
	}
	var supplied []*x509.Certificate
	for _, c := range append(slices.Clip(opts.Certificates), opts.Validate.Intermediates...) {
		if c == nil {
			continue
		}
		if x, err := c.X509(); err == nil {
			supplied = append(supplied, x)
		}
	}
	result, verr := sd.Verify(&cms.VerifyOptions{
		SignatureOnly: true, Certificates: supplied, Policy: opts.Validate.Policy, Time: at,
	})
	if result == nil || len(result.Signers) != 1 {
		if verr == nil {
			verr = malformed("token")
		}
		return nil, verr
	}
	signer := result.Signers[0]
	for _, d := range signer.Warnings {
		r.warn(RuleAlgorithm, d.Reference, d.Reason)
	}
	if !signer.SignatureValid {
		rule, reference, reason := RuleSignature, "RFC 5652 5.6", "the signature does not verify"
		var se *cms.SignerError
		if errors.As(signer.SignatureError, &se) {
			reference, reason = se.Reference, se.Err.Error()
			switch se.Rule {
			case "policy", "digest-algorithm":
				rule = RuleAlgorithm
			case "signing-certificate":
				rule = RuleESSCertificate
			case "signer-certificate":
				rule = RuleCertificate
			}
		}
		category := errs.ErrTampered
		for _, c := range []error{errs.ErrPolicy, errs.ErrUnsupported, errs.ErrWrongKey, errs.ErrFormat, errs.ErrLimit} {
			if errors.Is(signer.SignatureError, c) {
				category = c
				break
			}
		}
		r.add(rule, category, reference, reason)
	}
	si := signer.Signer
	_, v1 := si.SignedAttribute(cms.OIDAttributeSigningCertificate)
	_, v2 := si.SignedAttribute(cms.OIDAttributeSigningCertificateV2)
	if !v1 && !v2 {
		r.add(RuleESSCertificate, errs.ErrPolicy, "RFC 5816 2", "the token does not name the certificate that signed it")
	}

	c := signer.PKIXCertificate
	if c == nil {
		r.add(RuleCertificate, errs.ErrWrongKey, "RFC 3161 2.4.1", "the authority's certificate is not at hand")
		return done()
	}
	r.Signer = c
	// RFC 3161 2.3: one extended key usage extension, critical, with this
	// purpose alone.
	purposes, err := c.Extensions.ExtendedKeyUsage()
	x, has := c.Extension([]int{2, 5, 29, 37})
	if err != nil || !has || !x.Critical || len(purposes) != 1 || !purposes[0].Equal(oidTimeStamping) {
		r.add(RuleExtKeyUsage, errs.ErrPolicy, "RFC 3161 2.3", "not a certificate for time-stamping alone")
	}
	if info.TSA != nil && !names(c, *info.TSA) {
		r.add(RuleTSAName, errs.ErrPolicy, "RFC 3161 2.4.2", "the tsa name is not the signer's")
	}
	if info.Time.Before(c.NotBefore) || info.Time.After(c.NotAfter) {
		r.add(RuleTSAValidity, errs.ErrPolicy, "RFC 3161 2.4.2", "the time is outside the certificate's validity")
	}
	if !opts.SignatureOnly {
		r.trust(c, sd, &opts)
	}
	return done()
}

// names reports whether the general name is one of the certificate's.
func names(c *pkix.Certificate, g pkix.GeneralName) bool {
	if g.Kind == pkix.DirectoryName && g.Directory.Match(c.Subject) {
		return true
	}
	alternatives, err := c.Extensions.SubjectAltNames()
	return err == nil && slices.ContainsFunc(alternatives, func(a pkix.GeneralName) bool { return bytes.Equal(a.Raw, g.Raw) })
}

func (r *Report) trust(c *pkix.Certificate, sd *cms.SignedData, opts *VerifyOptions) {
	o := opts.Validate
	o.Intermediates = slices.Concat(o.Intermediates, sd.Certificates, opts.Certificates)
	now := o.Time
	if now.IsZero() {
		now = time.Now()
	}
	o.Time = r.Info.Time
	o.ExtKeyUsage = oidTimeStamping
	report, _ := validate.Validate(c, &o)
	// Data gathered after the time-stamp is as good as data from its time, and
	// better evidence.
	// Only an unknown status is asked again: a revocation or a hold that was
	// found stands.
	if o.DataTime.IsZero() && report.Revocation == validate.Unknown && len(o.CRLs)+len(o.OCSP) > 0 {
		later := o
		later.DataTime = now
		if again, _ := validate.Validate(c, &later); again.Verdict > report.Verdict ||
			again.Verdict == report.Verdict && again.RevocationEstablished() {
			report = again
		}
	}
	r.Path = report
	switch report.Verdict {
	case validate.Valid:
		r.Trust = Trusted
		if !report.RevocationEstablished() {
			r.Trust = TrustedUnrevokedUnknown
			r.warn(RuleTrust, "RFC 5280 6.3", "the revocation status of the authority is not established")
		}
		return
	case validate.Indeterminate:
		r.Trust = TrustUnknown
	default:
		r.Trust = Untrusted
	}
	category := errs.ErrPolicy
	if errors.Is(report.Err(), errs.ErrTampered) {
		category = errs.ErrTampered
	}
	r.add(RuleTrust, category, "RFC 5280 6.1", report.Err().Error())
}
