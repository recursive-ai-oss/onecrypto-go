package cms

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"time"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/stdpolicy"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
	"recursiveai.org/go/onecrypto/policy"
)

// VerifyOptions controls verification. A nil *VerifyOptions is the zero value,
// which fails with ErrNoTrustAnchors: say what to trust, or set SignatureOnly.
type VerifyOptions struct {
	// Roots are the trust anchors.
	Roots []*x509.Certificate
	// PKIXRoots is Roots in the form that also holds keys crypto/x509 cannot.
	// Setting both gives an error matching onecrypto.ErrFormat.
	PKIXRoots []*pkix.Certificate
	// Intermediates are untrusted certificates that may complete a chain, in
	// addition to those carried in the message.
	Intermediates []*x509.Certificate
	// PKIXIntermediates is Intermediates in the form that also holds keys
	// crypto/x509 cannot. Setting both gives an error matching
	// onecrypto.ErrFormat.
	PKIXIntermediates []*pkix.Certificate
	// CRLs and OCSP are revocation data for the chains, used beside what the
	// message carries. Nothing is fetched. A certificate whose status the data
	// does not settle is reported as RevocationUnknown, never as good; a
	// revoked one is never trusted.
	CRLs []*pkix.CRL
	OCSP []*pkix.OCSPBasicResponse
	// Revocation says which certificates must have a known status to be
	// trusted. The zero value, validate.RequireAll, asks it of every
	// certificate below the root. A signer for which nothing but that is
	// missing has Chain ChainRevocationUnknown, and the error matches
	// validate.ErrRevocationUnknown.
	Revocation validate.Scope
	// AllowUnknownRevocation trusts a chain although there is no data to
	// settle a status that Revocation requires. The result still says
	// RevocationUnknown.
	//
	// It does not cover data the caller supplied that could not be read: that may
	// revoke. Data the message carries that cannot be parsed is left out, as if
	// the message held none: whoever wrote it could have left it out, so it proves
	// nothing, and the status is whatever the other data shows, unknown without
	// any. A list or response that cannot be processed, such as one with a
	// critical extension or a signature algorithm that is not supported, fails
	// whoever supplied it (see validate.Revocation.Unread). One that nobody
	// entitled to answer signed, or that is not current, is no evidence.
	AllowUnknownRevocation bool
	// PathLimits bounds the work of path validation; zero fields mean the
	// defaults of validate.Limits. MaxSignatures and MaxSearchSteps are also
	// totals for the whole message, over all signers and countersigners,
	// counted apart for the caller's revocation data and the message's; the
	// totals default to 2048 and 20000. A signer the budget does not reach is
	// ChainUnknown with an error matching onecrypto.ErrLimit.
	PathLimits validate.Limits
	// SignatureOnly checks the signatures and decides no trust. Success then
	// says nothing about who signed: anyone can make a certificate with any
	// name.
	SignatureOnly bool
	// Certificates are candidates for signer certificates the message does
	// not carry.
	Certificates []*x509.Certificate
	// PKIXCertificates is Certificates in the form that also holds keys
	// crypto/x509 cannot. Setting both gives an error matching
	// onecrypto.ErrFormat.
	PKIXCertificates []*pkix.Certificate
	// Time is the instant at which certificates and algorithms are judged.
	// Zero means now. The signing-time attribute is never used for this.
	Time time.Time
	// KeyUsages lists the extended key usages of which a signer's chain must
	// allow one. Empty means x509.ExtKeyUsageEmailProtection: a certificate
	// passes when it names that purpose or any purpose, or has no extended key
	// usage at all. Name the purposes of other uses, or x509.ExtKeyUsageAny to
	// accept every one.
	KeyUsages []x509.ExtKeyUsage
	// SignerKeyUsage lists the key usage bits of which a signer certificate
	// with that extension must have one. Nil means digitalSignature or
	// contentCommitment; zero asks for none. It is applied where trust is
	// decided, and reported in the "key-usage" check either way.
	SignerKeyUsage *x509.KeyUsage
	// Policy judges algorithms and keys and sets the limits. Nil means
	// policy.Standard, which refuses MD5 signatures: see
	// [policy.Policy.AllowExistingMD5].
	Policy *policy.Policy
}

// ChainStatus says whether a signer's certificate is trusted.
type ChainStatus = validate.ChainStatus

// The chain statuses, those of package pkix/validate.
const (
	ChainNotChecked        = validate.ChainNotChecked
	ChainUntrusted         = validate.ChainUntrusted
	ChainUnknown           = validate.ChainUnknown
	ChainTrusted           = validate.ChainTrusted
	ChainRevocationUnknown = validate.ChainRevocationUnknown
)

// RevocationStatus says what is known about revocation.
type RevocationStatus = validate.RevocationStatus

// The revocation statuses, those of package pkix/validate.
const (
	RevocationUnknown = validate.RevocationUnknown
	RevocationGood    = validate.RevocationGood
	RevocationRevoked = validate.RevocationRevoked
)

// SignerResult is what was found out about one signer. The signature and the
// trust in the certificate are separate answers.
type SignerResult struct {
	// Signer is the parsed SignerInfo, with its attributes.
	Signer *SignerInfo
	// Certificate is the signer certificate. It is nil when none was found or
	// crypto/x509 cannot represent it.
	Certificate *x509.Certificate
	// PKIXCertificate is the same certificate as received, nil when none was
	// found.
	PKIXCertificate *pkix.Certificate

	// SignatureValid is true when the signature and everything it covers
	// check out under the certificate's key and the policy.
	SignatureValid bool
	// SignatureError is a *SignerError saying why SignatureValid is false.
	SignatureError error

	// DigestAlgorithm and KeyAlgorithm are empty when not recognised.
	DigestAlgorithm policy.Algorithm
	KeyAlgorithm    policy.Algorithm
	// RSAPSS is true for an RSASSA-PSS signature.
	RSAPSS bool
	// SigningTime is the signer's own claim, zero when absent. It is covered
	// by the signature only when SignatureValid is true.
	SigningTime time.Time
	// Warnings lists weak or deprecated algorithms that were accepted.
	Warnings []policy.Decision
	// Checks lists the rules that were looked at and how each came out, for
	// showing to a person.
	Checks []Check

	Chain ChainStatus
	// ChainError says why Chain is not ChainTrusted.
	ChainError error
	// Chains holds the verified path, leaf first. It is empty when the chain is
	// not trusted, or when crypto/x509 cannot represent one of its
	// certificates: PathReport has it then.
	Chains [][]*x509.Certificate
	// Revocation is the worst status of the certificates below the anchor.
	Revocation RevocationStatus
	// PathReport is the path validator's account of the chain, nil when no
	// trust was decided. Signers with one certificate share it.
	PathReport *validate.Report

	// Countersignatures has one entry for each countersignature over this
	// signature (RFC 5652 11.4), judged like a signer. They never change the
	// answer about this signer or the error of the verification: anyone who
	// holds a message can add or remove one. Check each one's SignatureValid,
	// or Trusted, before relying on it. Signer is nil in an entry whose
	// countersignature could not be read. A countersignature over a signature
	// that did not verify, whatever the reason, is never valid or trusted: its
	// "countersignatures" check fails, and so does the one of the signature it
	// is over. A countersignature over a signature that is valid but whose
	// signer is not trusted may itself be Trusted. Signers
	// can be removed from a message without any error: a caller that needs
	// particular signers must look for them.
	Countersignatures []*SignerResult
}

// Trusted reports whether the signature is valid and the certificate chains to
// one of the given roots.
func (r *SignerResult) Trusted() bool {
	return r != nil && r.SignatureValid && r.Chain == ChainTrusted
}

// EmailAddresses returns the addresses of the signer certificate: the
// rfc822Name entries of its subject alternative name and the emailAddress
// attributes of its subject (RFC 8550 section 3). Compare them with the sender
// of a message before showing the signature as theirs: trust in the chain does
// not say the signer is that sender. They mean nothing unless Trusted.
func (r *SignerResult) EmailAddresses() []string {
	if r == nil || r.PKIXCertificate == nil {
		return nil
	}
	return emailAddresses(r.PKIXCertificate)
}

// Result is the outcome of verifying a SignedData.
type Result struct {
	// ContentType is the type of the signed content.
	ContentType asn1.ObjectIdentifier
	Detached    bool
	// Signers has one entry per SignerInfo, in message order.
	Signers []*SignerResult
	// Certificates and CRLs are those carried in the message. Nothing vouches
	// for them.
	Certificates []*pkix.Certificate
	CRLs         [][]byte
}

// SignerError is the reason a signer was not accepted.
type SignerError struct {
	// Signer is the index of the SignerInfo.
	Signer int
	// Countersignature is true when the error is about a countersignature
	// over that signer, not about the signer itself.
	Countersignature bool
	// Rule names the check that failed, for example "message-digest".
	Rule string
	// Reference is the clause the rule comes from.
	Reference string
	// Err carries the detail and matches one of the onecrypto error
	// categories.
	Err error
}

func (e *SignerError) Error() string {
	who := "cms: signer " + strconv.Itoa(e.Signer)
	if e.Countersignature {
		who += " countersignature"
	}
	return who + ": " + e.Rule + " (" + e.Reference + "): " + e.Err.Error()
}

// Unwrap returns the detail.
func (e *SignerError) Unwrap() error { return e.Err }

type ruleError struct {
	rule, reference string
	err             error
}

func fail(rule, reference string, category error, format string, args ...any) *ruleError {
	return &ruleError{rule, reference, errs.New(category, fmt.Sprintf(format, args...))}
}

// digests supplies content digests: computed on demand from content held in
// memory, or computed beforehand while the content streamed past.
type digests struct {
	content []byte
	held    bool // content holds all of it
	sums    map[crypto.Hash][]byte
	// attrs has seen all of the content, when it was read as a stream.
	attrs *attrSetDetector
}

// isAttributeSet reports whether the content could be the signed attributes of
// another message. Content that was not looked at counts as if it were.
func (d *digests) isAttributeSet() bool {
	if d.attrs == nil {
		if !d.held {
			return true
		}
		d.attrs = &attrSetDetector{}
		d.attrs.Write(d.content)
	}
	return d.attrs.found()
}

func (d *digests) sum(h crypto.Hash) ([]byte, bool) {
	if s, ok := d.sums[h]; ok {
		return s, true
	}
	if !d.held {
		return nil, false
	}
	w := newHash(h)
	w.Write(d.content)
	if d.sums == nil {
		d.sums = map[crypto.Hash][]byte{}
	}
	d.sums[h] = w.Sum(nil)
	return d.sums[h], true
}

type verifier struct {
	opts   VerifyOptions
	policy *policy.Policy
	limits policy.Limits
	at     time.Time
	sd     *SignedData
	certs  []*pkix.Certificate
	// trust is nil when no trust is decided.
	trust *trustStore
	// direct is how many more content octets may be verified directly.
	direct int64
	// countersignatures is how many more may be checked in this message.
	countersignatures int
}

func newVerifier(opts *VerifyOptions) *verifier {
	v := &verifier{}
	if opts != nil {
		v.opts = *opts
	}
	v.policy = v.opts.Policy
	if v.policy == nil {
		v.policy = stdpolicy.Get()
	}
	v.limits = v.policy.Limits.WithDefaults()
	v.direct = v.limits.MaxContentSize
	v.countersignatures = v.limits.MaxSigners
	v.at = v.opts.Time
	if v.at.IsZero() {
		v.at = time.Now()
	}
	return v
}

// maxCandidates bounds the certificates tried for one signer identifier.
const maxCandidates = 8

func (v *verifier) run(sd *SignedData, d *digests) (*Result, error) {
	v.sd = sd
	res := &Result{
		ContentType:  sd.ContentType,
		Detached:     sd.Detached,
		Certificates: slices.Clone(sd.Certificates),
		CRLs:         slices.Clone(sd.CRLs),
	}
	if len(sd.Signers) == 0 {
		return res, ErrNoSigners
	}
	v.certs = slices.Clone(sd.Certificates)
	if len(v.opts.Certificates) > 0 && len(v.opts.PKIXCertificates) > 0 {
		return nil, errBothForms
	}
	for _, c := range v.opts.Certificates {
		if p, err := pkix.FromX509(c); err == nil {
			v.certs = append(v.certs, p)
		}
	}
	for _, c := range v.opts.PKIXCertificates {
		p, err := reparsed(c)
		if err != nil {
			return nil, err
		}
		v.certs = append(v.certs, p)
	}
	if !v.opts.SignatureOnly {
		t, err := v.newTrustStore(sd)
		if err != nil {
			return nil, err
		}
		v.trust = t
	}
	trust := v.trust != nil
	for i, si := range sd.Signers {
		r := v.signer(subject{index: i, contentType: sd.ContentType, d: d}, si, trust)
		res.Signers = append(res.Signers, r)
		if err := v.checkCountersignatures(i, r, trust); err != nil {
			return nil, err
		}
	}
	noteOutcomes(res.Signers, trust, v.opts.SignatureOnly)

	for _, r := range res.Signers {
		if !r.SignatureValid {
			return res, r.SignatureError
		}
	}
	if v.opts.SignatureOnly {
		return res, nil
	}
	if !trust {
		return res, ErrNoTrustAnchors
	}
	// A signer with something else wrong is reported before one whose
	// revocation status is all that is missing.
	for _, unchecked := range []bool{false, true} {
		for i, r := range res.Signers {
			if r.Chain != ChainTrusted && (r.Chain == ChainRevocationUnknown) == unchecked {
				return res, &SignerError{i, false, "chain", "RFC 5280 6", errs.Wrap(errs.ErrPolicy, "certificate is not trusted: "+r.Chain.String(), r.ChainError)}
			}
		}
	}
	return res, nil
}

// noteOutcomes records the checks that need the whole verification: the chain
// of every signer and countersigner, and their countersignatures.
func noteOutcomes(signers []*SignerResult, trust, signatureOnly bool) {
	for todo := slices.Clone(signers); len(todo) > 0; todo = todo[1:] {
		r := todo[0]
		todo = append(todo, r.Countersignatures...)
		if !trust && !signatureOnly && r.SignatureValid {
			r.note("chain", "RFC 5280 6", CheckUnsupported, ErrNoTrustAnchors)
		}
		if trust && r.SignatureValid {
			switch r.Chain {
			case ChainTrusted:
				status := CheckPassed
				if r.Revocation != RevocationGood {
					status = CheckRevocationUnknown
				}
				r.note("chain", "RFC 5280 6", status, nil)
			case ChainUnknown:
				r.note("chain", "RFC 5280 6", CheckUnsupported, r.ChainError)
			case ChainRevocationUnknown:
				r.note("chain", "RFC 5280 6", CheckRevocationUnknown, r.ChainError)
			default:
				r.note("chain", "RFC 5280 6", CheckFailed, r.ChainError)
			}
		}
		for _, c := range r.Countersignatures {
			status := CheckPassed
			err := c.SignatureError
			if !c.SignatureValid || trust && !c.Trusted() {
				if err == nil {
					err = c.ChainError
				}
				status = CheckFailed
				if c.SignatureValid && c.Chain == ChainRevocationUnknown {
					status = CheckRevocationUnknown
				}
			}
			r.note("countersignatures", "RFC 5652 11.4", status, err)
		}
	}
}

// candidates returns the certificates the signer identifier names.
func (v *verifier) candidates(si *SignerInfo) []*pkix.Certificate {
	var out []*pkix.Certificate
	for _, c := range v.certs {
		var match bool
		if si.Issuer != nil {
			match = si.SerialNumber != nil && bytes.Equal(c.Issuer.Raw, si.Issuer.Raw) && c.SerialNumber.Cmp(si.SerialNumber) == 0
		} else {
			id, ok := c.SubjectKeyID()
			match = ok && bytes.Equal(id, si.SubjectKeyID)
		}
		if match && !slices.ContainsFunc(out, func(o *pkix.Certificate) bool { return bytes.Equal(o.Raw, c.Raw) }) {
			out = append(out, c)
			if len(out) == maxCandidates {
				break
			}
		}
	}
	return out
}

// subject is what one SignerInfo signs.
type subject struct {
	// index is that of the signer of the SignedData concerned.
	index int
	// contentType is the content type of the message, and nil for a
	// countersignature, which signs a signature value and has none.
	contentType asn1.ObjectIdentifier
	d           *digests
}

func (v *verifier) signer(what subject, si *SignerInfo, trust bool) *SignerResult {
	d := what.d
	r := &SignerResult{Signer: si}
	if t, ok := si.SigningTime(); ok {
		r.SigningTime = t
	}
	candidates := v.candidates(si)
	if len(candidates) > 0 {
		r.setCertificate(candidates[0])
		r.note("signer-certificate", "RFC 5652 5.3", CheckPassed, nil)
	} else {
		r.note("signer-certificate", "RFC 5652 5.3", CheckFailed, errs.New(errs.ErrWrongKey, "cms: no certificate matches the signer identifier"))
	}
	// The first rule that fails is the reason given. The others are still
	// looked at, so that the checks tell the whole story.
	var first *ruleError
	// judge records how a rule came out, e being nil when it holds.
	judge := func(rule, ref string, e *ruleError) {
		if e == nil {
			r.note(rule, ref, CheckPassed, nil)
			return
		}
		status := CheckFailed
		if errors.Is(e.err, errs.ErrUnsupported) {
			status = CheckUnsupported
		}
		r.note(e.rule, e.reference, status, e.err)
		if first == nil {
			first = e
		}
	}
	reject := func() *SignerResult {
		r.SignatureError = &SignerError{what.index, what.contentType == nil, first.rule, first.reference, first.err}
		return r
	}

	hash, ok := signerDigestHash(si.DigestAlgorithm)
	if !ok {
		judge("digest-algorithm", "RFC 5652 5.3", fail("digest-algorithm", "RFC 5652 5.3", errs.ErrUnsupported, "digest algorithm %v not supported", si.DigestAlgorithm.Algorithm))
		return reject()
	}
	r.DigestAlgorithm = hashAlgorithm(hash)
	r.note("digest-algorithm", "RFC 5652 5.3", CheckPassed, nil)
	s, e := signatureScheme(si.SignatureAlgorithm, hash)
	if e != nil {
		judge(e.rule, e.reference, e)
		return reject()
	}
	r.RSAPSS = s.kind == kindPSS
	hashes := []crypto.Hash{hash}
	if s.kind == kindPSS && s.mgf != hash {
		hashes = append(hashes, s.mgf)
	}
	for _, h := range hashes {
		decision := v.policy.Check(hashAlgorithm(h), policy.UseVerify, v.at)
		if err := decision.Err(); err != nil {
			judge("policy", "policy", &ruleError{"policy", "policy", err})
			return reject()
		}
		if decision.Verdict == policy.Flagged {
			r.Warnings = append(r.Warnings, decision)
			r.note("digest-algorithm", decision.Reference, CheckWarning, nil)
		}
	}

	// signed is what the signature covers: the signed attributes, or the
	// content itself.
	signed := si.SignedAttributesDER()
	switch {
	case signed != nil:
		v.checkAttributes(what, si, hash, judge)
	// RFC 5652 5.3: signed attributes are required for any content type
	// other than id-data. A countersignature has no content type.
	case what.contentType != nil && !what.contentType.Equal(OIDData):
		judge("attributes", "RFC 5652 5.3", fail("attributes", "RFC 5652 5.3", errs.ErrFormat, "signed attributes are required for this content type"))
	case d.isAttributeSet():
		judge("stripped-attributes", "RFC 5652 5.4", fail("stripped-attributes", "RFC 5652 5.4", errs.ErrTampered,
			"the content is a set of signed attributes: this can be another message's signature"))
	}

	if len(candidates) == 0 {
		if first == nil {
			first = fail("signer-certificate", "RFC 5652 5.3", errs.ErrWrongKey, "no certificate matches the signer identifier")
		}
		return reject()
	}
	var unverified *ruleError
	verified, holds := false, false
	warnings := slices.Clip(r.Warnings)
	// kept is the result under the certificate reported so far.
	var kept *SignerResult
	for _, c := range candidates {
		// A signature can hold under a certificate the signer did not name,
		// which the checks tell apart.
		bound := v.checkSigningCertificate(si, c)
		decision, e := v.checkSignature(si, c, s, signed, d)
		if bound != nil {
			holds = holds || e == nil
			e = bound
		}
		if e != nil {
			if unverified == nil {
				unverified = e
			}
			continue
		}
		verified = true
		r.setCertificate(c)
		r.KeyAlgorithm = decision.Algorithm
		r.Warnings = warnings
		if decision.Verdict == policy.Flagged {
			r.Warnings = append(warnings, decision)
		}
		if trust && first == nil {
			v.checkChain(r)
			// Anyone can add a certificate with the same identifier. Only
			// one that tells more may take the place of the one before.
			if kept != nil && !replaces(r, kept) {
				*r = *kept
			}
			snapshot := *r
			kept = &snapshot
		}
		// Another certificate with the same identifier may be the trusted one.
		if !trust || first != nil || r.Chain == ChainTrusted {
			break
		}
	}
	if !verified {
		judge(unverified.rule, unverified.reference, unverified)
		if holds {
			r.note("signature", "RFC 5652 5.6", CheckPassed, nil)
		}
		return reject()
	}
	v.noteVerified(r, si)
	if first != nil {
		return reject()
	}
	r.SignatureValid = true
	return r
}

// replaces reports whether what was found under another certificate says
// more than what was found before: a revocation gives way only to a
// certificate that is trusted and known to be unrevoked, anything else only to
// one that is trusted or revoked. When nothing signed names the certificate of
// a signer, a revoked certificate for the same key makes the signer revoked.
func replaces(next, kept *SignerResult) bool {
	if kept.Revocation == RevocationRevoked {
		return next.Chain == ChainTrusted && next.Revocation == RevocationGood
	}
	return next.Chain == ChainTrusted || next.Revocation == RevocationRevoked ||
		next.Chain == ChainRevocationUnknown && kept.Chain != ChainTrusted
}

// noteVerified records the checks on the certificate that verified.
func (v *verifier) noteVerified(r *SignerResult, si *SignerInfo) {
	r.note("signature", "RFC 5652 5.6", CheckPassed, nil)
	_, v1 := si.SignedAttribute(OIDAttributeSigningCertificate)
	_, v2 := si.SignedAttribute(OIDAttributeSigningCertificateV2)
	if v1 || v2 {
		r.note("signing-certificate", "RFC 5035", CheckPassed, nil)
	}
	r.note("policy", "policy", CheckPassed, nil)
	for _, w := range r.Warnings {
		r.note("policy", w.Reference, CheckWarning, nil)
	}
	if key, err := certificateKey(r.PKIXCertificate); err == nil {
		if k, ok := key.pub.(*rsa.PublicKey); ok {
			status := CheckPassed
			if k.N.BitLen() < 2048 {
				status = CheckWarning
			}
			r.note("key-strength", "NIST SP 800-131A", status, nil)
		}
	}
	if err := v.keyUsage(r.PKIXCertificate); err != nil {
		r.note("key-usage", "RFC 5280 4.2.1.3", CheckFailed, err)
	} else if err := v.extendedKeyUsage(r.Certificate, r.PKIXCertificate); errors.Is(err, errs.ErrUnsupported) {
		r.note("key-usage", "RFC 5280 4.2.1.12", CheckUnsupported, err)
	} else if err != nil {
		r.note("key-usage", "RFC 5280 4.2.1.12", CheckFailed, err)
	} else {
		r.note("key-usage", "RFC 5280 4.2.1.3", CheckPassed, nil)
	}
}

// keyUsage applies RFC 5280 4.2.1.3 and RFC 8550 4.4.2: a key usage extension
// must allow one of the usages asked for, by default those for signing.
func (v *verifier) keyUsage(c *pkix.Certificate) error {
	required := x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment
	if v.opts.SignerKeyUsage != nil {
		required = *v.opts.SignerKeyUsage
	}
	usage, present, err := c.KeyUsage()
	if required != 0 && (err != nil || present && usage&required == 0) {
		return errs.New(errs.ErrPolicy, "cms: the key usage of the certificate does not allow signing")
	}
	return nil
}

// extendedKeyUsage looks at the signer certificate alone. Path building applies
// VerifyOptions.KeyUsages to the whole chain. c is nil for a certificate
// crypto/x509 cannot represent, whose extension is then not judged.
func (v *verifier) extendedKeyUsage(c *x509.Certificate, p *pkix.Certificate) error {
	if slices.Contains(v.opts.KeyUsages, x509.ExtKeyUsageAny) {
		return nil
	}
	if c == nil {
		if usages, err := p.Extensions.ExtendedKeyUsage(); err != nil || usages != nil {
			return errs.New(errs.ErrUnsupported, "cms: the extended key usage of this certificate cannot be judged")
		}
		return nil
	}
	if len(c.ExtKeyUsage)+len(c.UnknownExtKeyUsage) == 0 {
		return nil
	}
	for _, want := range v.usages() {
		if slices.Contains(c.ExtKeyUsage, want) || slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageAny) {
			return nil
		}
	}
	return errs.New(errs.ErrPolicy, "cms: the extended key usage of the certificate does not allow this use")
}

// usages is VerifyOptions.KeyUsages with its default.
func (v *verifier) usages() []x509.ExtKeyUsage {
	if len(v.opts.KeyUsages) == 0 {
		return []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection}
	}
	return v.opts.KeyUsages
}

func (r *SignerResult) setCertificate(c *pkix.Certificate) {
	r.PKIXCertificate = c
	r.Certificate, _ = c.X509()
}

// checkAttributes applies RFC 5652 5.3 and 11 to the signed attributes, one
// rule at a time.
func (v *verifier) checkAttributes(what subject, si *SignerInfo, hash crypto.Hash, judge func(rule, ref string, e *ruleError)) {
	judge("attributes", "RFC 5652 11", noRepeats(si.SignedAttributes))
	if what.contentType != nil {
		judge("content-type", "RFC 5652 11.1", checkContentType(si, what.contentType))
	} else if _, ok := si.SignedAttribute(OIDAttributeContentType); ok {
		// RFC 5652 11.4: a countersignature has no content type.
		judge("content-type", "RFC 5652 11.4", fail("content-type", "RFC 5652 11.4", errs.ErrFormat, "a countersignature must not have this attribute"))
	}
	judge("message-digest", "RFC 5652 11.2", checkMessageDigest(what.d, si, hash))
	if _, ok := si.SignedAttribute(OIDAttributeSigningTime); ok {
		judge("signing-time", "RFC 5652 11.3", checkSigningTime(si))
	}
	if _, ok := si.SignedAttribute(OIDAttributeAlgorithmProtection); ok {
		p, e := oneValue(si, OIDAttributeAlgorithmProtection, "algorithm-protection", "RFC 6211")
		if e == nil {
			e = checkAlgorithmProtection(p, si)
		}
		judge("algorithm-protection", "RFC 6211", e)
	}
}

func noRepeats(attrs []Attribute) *ruleError {
	seen := make(map[string]bool, len(attrs))
	for _, a := range attrs {
		t := a.Type.String()
		if seen[t] {
			return fail("attributes", "RFC 5652 11", errs.ErrFormat, "attribute %s appears twice", t)
		}
		seen[t] = true
	}
	return nil
}

// oneValue returns the single value of a signed attribute.
func oneValue(si *SignerInfo, t asn1.ObjectIdentifier, rule, ref string) (der.Element, *ruleError) {
	values, ok := si.SignedAttribute(t)
	if !ok {
		return der.Element{}, fail(rule, ref, errs.ErrFormat, "the attribute is missing")
	}
	if len(values) != 1 {
		return der.Element{}, fail(rule, ref, errs.ErrFormat, "the attribute does not have exactly one value")
	}
	e, err := der.Options{}.Decode(values[0])
	if err != nil {
		return der.Element{}, fail(rule, ref, errs.ErrFormat, "malformed value")
	}
	return e, nil
}

func checkContentType(si *SignerInfo, want asn1.ObjectIdentifier) *ruleError {
	const rule, ref = "content-type", "RFC 5652 11.1"
	ct, e := oneValue(si, OIDAttributeContentType, rule, ref)
	if e != nil {
		return e
	}
	if t, err := ct.OID(); err != nil || !ct.IsUniversal(der.TagOID) {
		return fail(rule, ref, errs.ErrFormat, "malformed value")
	} else if !t.Equal(want) {
		return fail(rule, ref, errs.ErrTampered, "does not match the content type of the message")
	}
	return nil
}

func checkMessageDigest(d *digests, si *SignerInfo, hash crypto.Hash) *ruleError {
	const rule, ref = "message-digest", "RFC 5652 11.2"
	md, e := oneValue(si, OIDAttributeMessageDigest, rule, ref)
	if e != nil {
		return e
	}
	if !md.IsUniversal(der.TagOctetString) || md.Constructed {
		return fail(rule, ref, errs.ErrFormat, "malformed value")
	}
	sum, ok := d.sum(hash)
	if !ok {
		return fail(rule, "RFC 5652 5.1", errs.ErrFormat, "the digest algorithm is not listed ahead of the content")
	}
	if subtle.ConstantTimeCompare(md.Content, sum) != 1 {
		return fail(rule, ref, errs.ErrTampered, "the content does not match the signed digest")
	}
	return nil
}

func checkSigningTime(si *SignerInfo) *ruleError {
	const rule, ref = "signing-time", "RFC 5652 11.3"
	st, e := oneValue(si, OIDAttributeSigningTime, rule, ref)
	if e != nil {
		return e
	}
	if _, err := st.Time(); err != nil {
		return fail(rule, ref, errs.ErrFormat, "malformed value")
	}
	return nil
}

func checkAlgorithmProtection(p der.Element, si *SignerInfo) *ruleError {
	const rule, ref = "algorithm-protection", "RFC 6211"
	bad := fail(rule, ref, errs.ErrFormat, "malformed value")
	f, err := p.ChildrenMax(2)
	// SignerInfo uses the signatureAlgorithm [1] form only.
	if err != nil || !p.IsUniversal(der.TagSequence) || len(f) != 2 || !f[1].IsContext(1) {
		return bad
	}
	digest, err := pkix.ParseAlgorithmIdentifier(f[0])
	if err != nil {
		return bad
	}
	// The [1] tag replaces the SEQUENCE tag of an AlgorithmIdentifier.
	seq := f[1]
	seq.Class, seq.Tag = der.ClassUniversal, der.TagSequence
	signature, err := pkix.ParseAlgorithmIdentifier(seq)
	if err != nil {
		return bad
	}
	same := func(a, b pkix.AlgorithmIdentifier) bool {
		return a.Algorithm.Equal(b.Algorithm) &&
			(bytes.Equal(a.Parameters, b.Parameters) || a.HasNullOrNoParameters() && b.HasNullOrNoParameters())
	}
	if !same(digest, si.DigestAlgorithm) || !same(signature, si.SignatureAlgorithm) {
		return fail(rule, ref, errs.ErrTampered, "the algorithms of the SignerInfo are not the signed ones")
	}
	return nil
}

// checkSigningCertificate requires the ESS attribute, when present, to name
// the certificate (RFC 2634 5.4, RFC 5035).
func (v *verifier) checkSigningCertificate(si *SignerInfo, c *pkix.Certificate) *ruleError {
	const rule, ref = "signing-certificate", "RFC 5035"
	bad := fail(rule, ref, errs.ErrFormat, "malformed value")
	for _, version := range []struct {
		oid  asn1.ObjectIdentifier
		hash crypto.Hash
		v2   bool
	}{{OIDAttributeSigningCertificate, crypto.SHA1, false}, {OIDAttributeSigningCertificateV2, crypto.SHA256, true}} {
		values, ok := si.SignedAttribute(version.oid)
		if !ok {
			continue
		}
		if len(values) != 1 {
			return bad
		}
		e, err := der.Options{}.Decode(values[0])
		if err != nil {
			return bad
		}
		// SigningCertificate, its certs list, and the first ESSCertID.
		for range 2 {
			f, err := e.ChildrenMax(v.limits.MaxCertificates)
			if err != nil || len(f) == 0 || !e.IsUniversal(der.TagSequence) {
				return bad
			}
			e = f[0]
		}
		id, err := e.ChildrenMax(3)
		if err != nil || len(id) == 0 || !e.IsUniversal(der.TagSequence) {
			return bad
		}
		hash := version.hash
		if version.v2 && id[0].IsUniversal(der.TagSequence) {
			a, err := pkix.ParseAlgorithmIdentifier(id[0])
			if err != nil {
				return bad
			}
			var known bool
			if hash, known = digestHash(a); !known {
				return fail(rule, ref, errs.ErrUnsupported, "certificate hash algorithm not supported")
			}
			if err := v.policy.Check(policy.HashAlgorithm(hash), policy.UseVerify, v.at).Err(); err != nil {
				return &ruleError{"policy", "policy", err}
			}
			id = id[1:]
		}
		if len(id) == 0 || !id[0].IsUniversal(der.TagOctetString) || id[0].Constructed {
			return bad
		}
		h := hash.New()
		h.Write(c.Raw)
		if !bytes.Equal(h.Sum(nil), id[0].Content) {
			return fail(rule, ref, errs.ErrTampered, "the signer named a different certificate")
		}
	}
	return nil
}

func (v *verifier) checkSignature(si *SignerInfo, c *pkix.Certificate, s scheme, signed []byte, d *digests) (policy.Decision, *ruleError) {
	var none policy.Decision
	const rule, ref = "signature", "RFC 5652 5.6"
	key, err := certificateKey(c)
	if err != nil {
		return none, &ruleError{rule, ref, err}
	}
	decision := v.policy.CheckKey(key.pub, policy.UseVerify, v.at)
	if err := decision.Err(); err != nil {
		return none, &ruleError{"policy", "policy", err}
	}
	if !s.fits(key.pub) {
		return none, fail(rule, ref, errs.ErrWrongKey, "the certificate key does not fit the signature algorithm")
	}
	if !key.allows(s) {
		return none, fail(rule, "RFC 4055 3.3", errs.ErrWrongKey, "the certificate key does not allow this signature algorithm")
	}

	if s.kind == kindPQ {
		// The digest signs the content where there are signed attributes, and
		// has no part otherwise, except in a composite, which is tied to one.
		pre, least, only := pqDigest(pqAlgorithm(key.pub), key.pub)
		if only && s.hash != pre || signed != nil && hashSize(s.hash) < least {
			return none, fail(rule, "RFC 9882 3.3", errs.ErrPolicy, "the digest algorithm is not one for this signature algorithm")
		}
	}

	// message is the digest of what is signed, or for the signatures made
	// over the octets themselves, those.
	message := signed
	switch {
	case s.kind.pure():
		if message == nil {
			if !d.held {
				return none, fail(rule, "RFC 8419 3", errs.ErrUnsupported,
					"a signature over the content itself needs the whole content: use VerifyBytes or VerifyDetached")
			}
			// Each such check hashes the whole content again, so signers and
			// certificates must not multiply the work without bound.
			if v.direct -= int64(len(d.content)); v.direct < 0 {
				return none, fail(rule, "RFC 8419 3", errs.ErrLimit, "too many signatures directly over this content")
			}
			message = d.content
		}
	case signed != nil:
		h := newHash(s.hash)
		h.Write(signed)
		message = h.Sum(nil)
	default:
		sum, ok := d.sum(s.hash)
		if !ok {
			return none, fail(rule, "RFC 5652 5.1", errs.ErrFormat, "the digest algorithm is not listed ahead of the content")
		}
		message = sum
	}
	if !s.verify(key.pub, message, si.Signature) {
		return none, fail(rule, ref, errs.ErrTampered, "the signature is not valid for this key")
	}
	return decision, nil
}

// checkCountersignatures judges the countersignatures over one signer, and
// those over them, without recursion. Only a limit makes it fail.
func (v *verifier) checkCountersignatures(index int, signer *SignerResult, trust bool) error {
	type target struct {
		r     *SignerResult
		depth int
	}
	todo := []target{{signer, 1}}
	for len(todo) > 0 {
		t := todo[0]
		todo = todo[1:]
		// RFC 5652 11.4: the attribute may occur several times, each with
		// several values.
		for _, a := range t.r.Signer.UnsignedAttributes {
			if !a.Type.Equal(OIDAttributeCountersignature) {
				continue
			}
			for _, value := range a.Values {
				if v.countersignatures--; v.countersignatures < 0 {
					return limited("countersignature count")
				}
				var r *SignerResult
				si, err := v.parseCountersignature(value)
				switch {
				case err != nil:
					r = &SignerResult{SignatureError: &SignerError{index, true, "countersignature", "RFC 5652 11.4", err}}
					r.note("countersignature", "RFC 5652 11.4", CheckFailed, err)
				case t.depth > v.limits.MaxCountersignatureDepth:
					r = &SignerResult{Signer: si, SignatureError: &SignerError{index, true, "countersignature", "RFC 5652 11.4", limited("countersignature depth")}}
				default:
					d := &digests{content: t.r.Signer.Signature, held: true}
					r = v.signer(subject{index: index, d: d}, si, trust)
					// Signing the value of a signature that does not verify says
					// nothing about that signer: an old signature over any octets
					// would "countersign" a made-up signer holding them.
					if !t.r.SignatureValid {
						r.disown(index)
					}
					todo = append(todo, target{r, t.depth + 1})
				}
				t.r.Countersignatures = append(t.r.Countersignatures, r)
			}
		}
	}
	return nil
}

// disown rejects a countersignature over a signature that did not verify or
// could not be checked: the key signed those octets, which says nothing about
// the signer they are attributed to.
func (r *SignerResult) disown(index int) {
	const rule, ref = "countersignatures", "RFC 5652 11.4"
	err := errs.New(errs.ErrTampered, "cms: the countersigned signature is not verified")
	r.note(rule, ref, CheckFailed, err)
	if r.SignatureValid {
		r.SignatureValid = false
		r.SignatureError = &SignerError{index, true, rule, ref, err}
	}
	if r.Chain != ChainNotChecked {
		r.Chain, r.Chains, r.ChainError = ChainUnknown, nil, err
		r.PathReport = nil
	}
}

func (v *verifier) parseCountersignature(value []byte) (*SignerInfo, error) {
	e, err := derOptions(v.limits).Decode(value)
	if err != nil {
		return nil, err
	}
	return parseSignerInfo(e, v.limits)
}

// Verify checks every signer of a parsed SignedData that carries its content.
// See [Verify] for the meaning of the result and the error.
func (sd *SignedData) Verify(opts *VerifyOptions) (*Result, error) {
	if len(sd.Signers) > 0 && (sd.Detached || sd.Content == nil) {
		return nil, malformed("call: the content is not in the SignedData, use VerifyDetached")
	}
	return newVerifier(opts).run(sd, &digests{content: sd.Content, held: true})
}

// VerifyDetached checks every signer of a parsed detached SignedData over
// content. The content is read once and not held in memory, except when a
// signer used EdDSA without signed attributes, which signs the content
// itself; that case holds it, up to the MaxContentSize limit.
func (sd *SignedData) VerifyDetached(content io.Reader, opts *VerifyOptions) (*Result, error) {
	if !sd.Detached {
		return nil, malformed("call: the message carries its own content, use Verify")
	}
	v := newVerifier(opts)
	d := &digests{sums: map[crypto.Hash][]byte{}}
	hold, bare := false, false
	var hashes hashSet
	for _, si := range sd.Signers {
		h, ok := signerDigestHash(si.DigestAlgorithm)
		if !ok {
			continue // reported for that signer
		}
		hashes.add(h)
		if si.signedAttrs == nil {
			bare = true
			oid := si.SignatureAlgorithm.Algorithm
			hold = hold || oid.Equal(oidEd25519) || oid.Equal(oidEd448) || pqSignatureOID(oid)
		}
	}
	w := hashes.writer()
	if bare && !hold {
		d.attrs = &attrSetDetector{}
		w = io.MultiWriter(w, d.attrs)
	}
	var held bytes.Buffer
	if hold {
		limit := v.limits.MaxContentSize
		n, err := io.Copy(io.MultiWriter(w, &held), io.LimitReader(content, oneOver(limit)))
		if err != nil {
			return nil, err
		}
		if n > limit {
			return nil, limited("content size")
		}
		d.content, d.held = held.Bytes(), true
	} else if len(sd.Signers) > 0 {
		if _, err := io.Copy(w, content); err != nil {
			return nil, err
		}
	}
	hashes.sumInto(d.sums)
	return v.run(sd, d)
}

// VerifyDetached reads the detached signature msg and checks it over content,
// which must be the exact signed octets (for S/MIME, the canonical MIME part).
// A message that carries content of its own is refused with an error matching
// onecrypto.ErrFormat, even when that content is the same: use [Verify], which
// returns it, and compare.
// See [Verify] for the meaning of the result and the error, and
// [SignedData.VerifyDetached] for memory use.
func VerifyDetached(msg, content io.Reader, opts *VerifyOptions) (*Result, error) {
	l := newVerifier(opts).limits
	data, err := io.ReadAll(io.LimitReader(msg, oneOver(int64(l.MaxMessageOverhead))))
	if err != nil {
		return nil, err
	}
	if len(data) > l.MaxMessageOverhead {
		return nil, limited("message size")
	}
	sd, err := ParseSignedData(data, l)
	if err != nil {
		return nil, err
	}
	return sd.VerifyDetached(content, opts)
}

// VerifyBytes verifies a whole message that carries its content, and returns
// the content only when the error is nil. See [Verify] for the meaning of the
// result and the error.
func VerifyBytes(msg []byte, opts *VerifyOptions) ([]byte, *Result, error) {
	sd, err := ParseSignedData(msg, newVerifier(opts).limits)
	if err != nil {
		return nil, nil, err
	}
	res, err := sd.Verify(opts)
	if err != nil {
		return nil, res, err
	}
	return bytes.Clone(sd.Content), res, nil
}
