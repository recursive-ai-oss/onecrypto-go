package ades

// This file holds the evidence at hand for a signature and asks package
// pkix/validate about certification paths.

import (
	"bytes"
	"cmp"
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"slices"
	"time"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"

	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
)

// validator is what the verdicts need of path building, revocation checking
// and time-stamp checking.
type validator interface {
	// path judges a certificate and the path to a trust anchor.
	path(leaf *certificate, q pathQuery) pathResult
	// token checks a time-stamp token, the signature on it and that it is over
	// what covered gives the digest of, under the algorithms accepted at at. It does not
	// judge the path of the authority. The token is returned with the error
	// when only its imprint is wrong. covered is called only for a token that
	// is otherwise in order.
	token(der []byte, covered stamped, at time.Time) (*token, error)
}

// Bounds on what one signature may bring along.
const (
	maxCertificates  = 256
	maxRevocations   = 256
	maxTimestamps    = 32
	maxProperties    = 1024
	maxPaths         = 16
	maxEvidenceBytes = 32 << 20
)

// Bounds on what the caller brings. They are apart from those on what a
// signature carries, so that neither takes the other's room.
const (
	maxCallerCertificates = 4096
	maxCallerRevocations  = 4096
	maxCallerBytes        = 256 << 20
)

// certificate is one certificate as received. x is nil when crypto/x509
// cannot read it.
type certificate struct {
	raw  []byte
	full *pkix.Certificate
	x    *x509.Certificate
	key  crypto.PublicKey
}

func readCertificate(der []byte) *certificate {
	full, err := pkix.ParseCertificate(der, nil)
	if err != nil {
		return nil
	}
	c := &certificate{raw: full.Raw, full: full}
	if x, err := x509.ParseCertificate(der); err == nil {
		c.x = x
		c.key = x.PublicKey
	}
	if c.key == nil {
		if key, err := full.PublicKey.Key(); err == nil {
			c.key = key
		}
	}
	return c
}

type crlItem struct {
	raw  []byte
	list *pkix.CRL
	// caller says that the caller supplied it, and embedded that the signature
	// carries it; both may hold.
	caller, embedded bool
}

type ocspItem struct {
	raw   []byte // the OCSPResponse
	basic *pkix.OCSPBasicResponse
	// As in crlItem.
	caller, embedded bool
}

// evidence is the certificates and revocation data at hand for one signature.
// The caller's is added first and counted apart from what the signature
// carries.
type evidence struct {
	certs []*certificate
	crls  []*crlItem
	ocsps []*ocspItem
	// caller and carried count what each source has brought.
	caller, carried tally
	// unread is why something the signature carries was not taken in. While it
	// is set no certificate is reported as not revoked: what was left out may
	// say that it is.
	unread error
	// read is shared by all the evidence of one call.
	read *readings
}

type tally struct{ certs, crls, ocsps, size int }

// source is the tally and the bounds that apply to what is added.
func (e *evidence) source(embedded bool) (*tally, tally) {
	if embedded {
		return &e.carried, tally{maxCertificates, maxRevocations, maxRevocations, maxEvidenceBytes}
	}
	return &e.caller, tally{maxCallerCertificates, maxCallerRevocations, maxCallerRevocations, maxCallerBytes}
}

// note records that something the signature carries could not be used.
func (e *evidence) note(err error) {
	if e.unread == nil {
		e.unread = err
	}
}

// clone returns evidence that more can be added to without changing e.
func (e *evidence) clone() *evidence {
	c := *e
	c.certs = slices.Clone(e.certs)
	c.crls = make([]*crlItem, len(e.crls))
	for i, x := range e.crls {
		item := *x
		c.crls[i] = &item
	}
	c.ocsps = make([]*ocspItem, len(e.ocsps))
	for i, x := range e.ocsps {
		item := *x
		c.ocsps[i] = &item
	}
	return &c
}

// hasRoots reports whether trust anchors were named.
func (o *VerifyOptions) hasRoots() bool { return len(o.Roots) > 0 || len(o.PKIXRoots) > 0 }

// bothForms returns the encodings of the certificates of whichever list is set.
func bothForms(field string, std []*x509.Certificate, model []*pkix.Certificate) ([][]byte, error) {
	if len(std) > 0 && len(model) > 0 {
		return nil, formatError("set " + field + " or PKIX" + field + ", not both")
	}
	var out [][]byte
	for _, c := range std {
		if c == nil {
			return nil, formatError("a nil certificate in the options")
		}
		out = append(out, c.Raw)
	}
	for _, c := range model {
		if c == nil {
			return nil, formatError("a nil certificate in the options")
		}
		out = append(out, c.Raw)
	}
	return out, nil
}

// callerEvidence reads what the options bring. Anything that cannot be taken
// in is an error: a verdict must not be reached as if it had not been given.
func callerEvidence(o *VerifyOptions) (*evidence, error) {
	e := &evidence{read: &readings{}}
	certificates, err := bothForms("Certificates", o.Certificates, o.PKIXCertificates)
	if err != nil {
		return nil, err
	}
	roots, err := bothForms("Roots", o.Roots, o.PKIXRoots)
	if err != nil {
		return nil, err
	}
	for _, der := range slices.Concat(certificates, roots) {
		if _, err := e.addCertificate(der, false); err != nil {
			return nil, fmt.Errorf("ades: a certificate of the options: %w", err)
		}
	}
	for i, list := range o.CRLs {
		if list == nil {
			return nil, formatError("a nil revocation list in the options")
		}
		if err := e.addCRL(list.Raw, false); err != nil {
			return nil, fmt.Errorf("ades: VerifyOptions.CRLs[%d]: %w", i, err)
		}
	}
	for i, answer := range o.OCSP {
		if answer == nil {
			return nil, formatError("a nil OCSP response in the options")
		}
		response, err := ocspResponse(answer.Raw)
		if err == nil {
			err = e.addOCSP(response, false)
		}
		if err != nil {
			return nil, fmt.Errorf("ades: VerifyOptions.OCSP[%d]: %w", i, err)
		}
	}
	return e, nil
}

// addCertificate returns the certificate of the encoding, adding it when new.
// embedded says that the signature carries it.
func (e *evidence) addCertificate(der []byte, embedded bool) (*certificate, error) {
	for _, c := range e.certs {
		if bytes.Equal(c.raw, der) {
			return c, nil
		}
	}
	n, max := e.source(embedded)
	if n.certs >= max.certs || len(der) > max.size-n.size {
		return nil, limited("certificate count or size")
	}
	c := e.read.certificate(der)
	if c == nil {
		return nil, formatError("a certificate cannot be read")
	}
	n.certs++
	n.size += len(der)
	e.certs = append(e.certs, c)
	return c, nil
}

func (e *evidence) addCRL(der []byte, embedded bool) error {
	for _, c := range e.crls {
		if bytes.Equal(c.raw, der) {
			c.embedded = c.embedded || embedded
			return nil
		}
	}
	n, max := e.source(embedded)
	if n.crls >= max.crls || len(der) > max.size-n.size {
		return limited("revocation list count or size")
	}
	list, err := e.read.crl(der)
	if err != nil {
		return errs.Wrap(errs.ErrFormat, "ades: a revocation list cannot be read", err)
	}
	n.crls++
	n.size += len(der)
	e.crls = append(e.crls, &crlItem{raw: list.Raw, list: list, caller: !embedded, embedded: embedded})
	return nil
}

func (e *evidence) addOCSP(der []byte, embedded bool) error {
	for _, o := range e.ocsps {
		if bytes.Equal(o.raw, der) {
			o.embedded = o.embedded || embedded
			return nil
		}
	}
	n, max := e.source(embedded)
	if n.ocsps >= max.ocsps || len(der) > max.size-n.size {
		return limited("OCSP response count or size")
	}
	r, err := e.read.ocsp(der)
	if err != nil {
		return errs.Wrap(errs.ErrFormat, "ades: an OCSP response cannot be read", err)
	}
	if r.Status != pkix.OCSPSuccessful || r.Basic == nil {
		return unsupported("an OCSP response without a basic response")
	}
	n.ocsps++
	n.size += len(der)
	e.ocsps = append(e.ocsps, &ocspItem{raw: r.Raw, basic: r.Basic, caller: !embedded, embedded: embedded})
	for _, c := range r.Basic.Certificates {
		if _, err := e.addCertificate(c.Raw, embedded); err != nil {
			return err
		}
	}
	return nil
}

var oidOCSPRevocationInfo = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 16, 2}

// addRevocationInfo takes one RevocationInfoChoice of a CMS message the
// signature carries: a CRL (RFC 5652 section 10.2.1) or an OCSP response
// (RFC 5940).
func (e *evidence) addRevocationInfo(data []byte) error {
	v, rest, err := der.Parse(data)
	if err != nil || len(rest) != 0 {
		return formatError("malformed revocation information")
	}
	if v.IsUniversal(der.TagSequence) {
		return e.addCRL(data, true)
	}
	other, err := v.Children()
	if err != nil || len(other) != 2 {
		return unsupported("revocation information of an unknown kind")
	}
	if id, err := other[0].OID(); err != nil || !id.Equal(oidOCSPRevocationInfo) {
		return unsupported("revocation information of an unknown kind")
	}
	return e.addOCSP(other[1].Raw, true)
}

type purpose uint8

const (
	forSigning purpose = iota
	forTimestamping
)

type pathQuery struct {
	// at is the instant the certificate must have been good at: the time of
	// verification, or an earlier one that is proven.
	at      time.Time
	purpose purpose
	// embedded restricts revocation data to what the signature carries, of
	// any age: it asks what the signature holds, not what is true now.
	embedded bool
}

type pathResult struct {
	chain []*certificate
	// x509Chain is the same path, nil when crypto/x509 cannot read all of it.
	x509Chain []*x509.Certificate
	status    ChainStatus
	// sub and err say why status is not ChainTrusted or revocation not good.
	sub        SubIndication
	err        error
	revocation RevocationStatus
	revokedAt  time.Time
	// curtailed is set when supplied revocation data was not read, for a work
	// limit or any other reason, which no option allows.
	curtailed bool
	// lacking is set when a certificate that the options require a status for
	// has none.
	lacking bool
	// crls, ocsps and signers are what settled the status of the path.
	crls    []*crlItem
	ocsps   []*ocspItem
	signers []*certificate
}

// pkixChain is the path, leaf first, when it was accepted.
func (p pathResult) pkixChain() []*pkix.Certificate {
	if p.status != ChainTrusted {
		return nil
	}
	var out []*pkix.Certificate
	for _, c := range p.chain {
		out = append(out, c.full)
	}
	return out
}

type standardValidator struct {
	opts    *VerifyOptions
	ev      *evidence
	anchors []validate.Anchor // of VerifyOptions.Roots
}

func newValidator(opts *VerifyOptions, ev *evidence) *standardValidator {
	v := &standardValidator{opts: opts, ev: ev}
	if opts.TrustedLists == nil {
		// callerEvidence has refused both forms at once.
		roots, _ := bothForms("Roots", opts.Roots, opts.PKIXRoots)
		for _, der := range roots {
			if p, err := pkix.ParseCertificate(der, nil); err == nil {
				v.anchors = append(v.anchors, validate.Anchor{Certificate: p})
			}
		}
	}
	return v
}

// anchorsFor returns what is trusted for the query.
func (v *standardValidator) anchorsFor(q pathQuery) []validate.Anchor {
	if l := v.opts.TrustedLists; l != nil {
		return l.Anchors(q.at, q.purpose == forTimestamping)
	}
	return v.anchors
}

var oidTimeStamping = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 8}

// ocspMaxAge is how long an OCSP response without nextUpdate stays current.
const ocspMaxAge = 24 * time.Hour

func (v *standardValidator) path(leaf *certificate, q pathQuery) pathResult {
	r := pathResult{status: ChainUnknown, sub: NoCertificateChainFound}
	if v.opts.TrustedLists == nil && !v.opts.hasRoots() {
		r.status, r.err = ChainNotChecked, errs.New(validate.ErrNoTrustAnchors, "ades: no trust anchors: set Roots or TrustedLists")
		return r
	}
	// RFC 5280 section 4.2.1.3: a key usage extension must allow signing.
	usage, present, err := leaf.full.KeyUsage()
	// The path of a certificate that may not sign is built all the same: a
	// revocation must be reported whatever else is wrong.
	var unfit error
	if err != nil || present && !(v.opts.AllowAnyKeyUsage && q.purpose == forSigning) && usage&(x509.KeyUsageDigitalSignature|x509.KeyUsageContentCommitment) == 0 {
		unfit = refused("the key usage of the certificate does not allow signing")
	}
	o := &validate.Options{
		Anchors: v.anchorsFor(q), Time: q.at, DataTime: v.opts.Time,
		PastTime: q.at.Before(v.opts.Time), PastTimeAllReasons: true,
		Freshness: validate.FreshnessSinceTime, ClockSkew: v.opts.skew(), OCSPMaxAge: ocspMaxAge,
		Revocation: validate.RequireAll,
		// The signature algorithms of certificates and the sections 6 rules of
		// RFC 5280 are checked; how issuers fill in the rest is not.
		LenientStructure: true,
		Policy:           v.opts.Policy,
		Budget:           v.opts.budget,
	}
	if q.embedded {
		o.Freshness = validate.FreshnessAny
	}
	if q.purpose == forTimestamping {
		o.ExtKeyUsage = oidTimeStamping
	}
	for _, c := range v.ev.certs {
		o.Intermediates = append(o.Intermediates, c.full)
	}
	crls := map[*pkix.CRL]*crlItem{}
	for _, c := range v.ev.crls {
		if !q.embedded || c.embedded {
			// What only the signature brought has work of its own, and cannot
			// keep what the caller gave from being read.
			if c.caller {
				o.CRLs = append(o.CRLs, c.list)
			} else {
				o.EmbeddedCRLs = append(o.EmbeddedCRLs, c.list)
			}
			crls[c.list] = c
		}
	}
	ocsps := map[*pkix.OCSPBasicResponse]*ocspItem{}
	for _, x := range v.ev.ocsps {
		if !q.embedded || x.embedded {
			if x.caller {
				o.OCSP = append(o.OCSP, x.basic)
			} else {
				o.EmbeddedOCSP = append(o.EmbeddedOCSP, x.basic)
			}
			ocsps[x.basic] = x
		}
	}
	// The report says all that the error does.
	report, verdictErr := validate.Validate(leaf.full, o)
	if len(report.Chain) == 0 {
		if unfit != nil {
			r.status, r.sub, r.err = ChainUntrusted, ChainConstraintsFailure, unfit
			return r
		}
		r.err = verdictErr
		return r
	}
	complete := true
	for _, m := range report.Chain {
		c := v.held(m.Certificate)
		if c == nil {
			r.status, r.err = ChainUnknown, unsupported("certificate of the path not readable")
			if unfit != nil {
				r.status, r.sub, r.err = ChainUntrusted, ChainConstraintsFailure, unfit
			}
			if report.Revocation == validate.RevocationRevoked {
				r.revocation = RevocationRevoked
			}
			return r
		}
		r.chain = append(r.chain, c)
		if c.x == nil {
			complete = false
			continue
		}
		r.x509Chain = append(r.x509Chain, c.x)
	}
	if !complete {
		r.x509Chain = nil
	}

	r.status, r.sub, r.revocation = ChainTrusted, "", RevocationGood
	if report.ChainVerdict != validate.Valid || report.UsageVerdict != validate.Valid {
		r.status, r.sub = judgeFindings(report, leaf.full, q.at)
		r.err = verdictErr
	}
	// unread is why supplied data about some certificate was passed over.
	unread, limit := "", report.LimitReached
	// An anchor above the target is not looked up; a target that is itself an
	// anchor is, in what was supplied.
	for i, m := range report.Chain {
		s := m.Revocation
		unread = cmp.Or(unread, s.Unread)
		limit = limit || s.LimitReached
		switch {
		case s.Status == validate.RevocationRevoked:
			if r.revocation != RevocationRevoked {
				r.revocation, r.revokedAt = RevocationRevoked, s.At
				if r.status == ChainTrusted {
					r.sub, r.err = revocationVerdict(report.Chain, v.ev.read)
				}
			}
		case !m.Anchor && s.Status == validate.RevocationUnknown:
			required := v.opts.Revocation == validate.RequireAll || v.opts.Revocation == validate.RequireEndEntity && i == 0
			r.lacking = r.lacking || required
			if r.revocation == RevocationGood {
				r.revocation = RevocationUnknown
				if r.status == ChainTrusted {
					r.sub, r.err = RevocationDataNotYetObtained, errs.New(validate.ErrRevocationUnknown, "ades: no usable revocation data for a certificate of the path")
				}
			}
		}
		for _, l := range s.CRLs {
			if item := crls[l]; item != nil {
				r.crls = append(r.crls, item)
			}
		}
		for _, b := range s.OCSP {
			if item := ocsps[b]; item != nil {
				r.ocsps = append(r.ocsps, item)
			}
		}
		for _, x := range s.Signers {
			if c := v.held(x); c != nil && !slices.Contains(r.signers, c) {
				r.signers = append(r.signers, c)
			}
		}
	}
	if (limit || unread != "") && r.revocation != RevocationRevoked {
		r.curtailed, r.revocation = true, RevocationUnknown
		if r.status == ChainTrusted {
			cause := unsupported("revocation data was not read: " + unread)
			if limit {
				cause = limited("work on revocation data")
			}
			r.sub, r.err = RevocationDataNotYetObtained, errs.Tag(cause, validate.ErrRevocationUnknown)
		}
	}
	if v.ev.unread != nil && r.revocation != RevocationRevoked {
		// Whatever the scope, data passed over may have revoked anything.
		r.lacking = true
		r.revocation = RevocationUnknown
		if r.status == ChainTrusted {
			r.sub, r.err = RevocationDataNotYetObtained, errs.Tag(v.ev.unread, validate.ErrRevocationUnknown)
		}
	}
	if unfit != nil {
		r.status, r.sub, r.err = ChainUntrusted, ChainConstraintsFailure, unfit
	}
	// EN 319 102-1 section 5.2.6.4: step 2 b) and d) find a revocation before
	// the constraints of step 3 and the validity period of step 5 are looked
	// at, so it gives the sub-indication. The error still names the other fault.
	if r.status != ChainTrusted && r.sub != NoCertificateChainFound && r.revocation == RevocationRevoked {
		// The error stays that of validation, which names the other fault.
		r.sub, _ = revocationVerdict(report.Chain, v.ev.read)
	}
	return r
}

// revocationVerdict is the sub-indication and error for a path on which a
// certificate is revoked (EN 319 102-1 section 5.2.6.4 step 2).
func revocationVerdict(chain []validate.Certificate, read *readings) (SubIndication, error) {
	revoked := refused("a certificate of the path is revoked")
	if chain[0].Revocation.Status != validate.RevocationRevoked {
		return RevokedCANoProof, revoked
	}
	held, next := onHold(chain[0], read)
	if !held {
		return RevokedNoProof, revoked
	}
	// Waiting cannot help when an authority above is revoked for good.
	for _, m := range chain[1:] {
		if m.Revocation.Status != validate.RevocationRevoked {
			continue
		}
		if held, _ := onHold(m, read); !held {
			return RevokedCANoProof, revoked
		}
	}
	// Step 2 c): the hold may yet be lifted.
	msg := "the certificate of the signer is on hold"
	if !next.IsZero() {
		msg += ", next status update " + next.UTC().Format(time.RFC3339)
	}
	return RevocationDataNotYetObtained, refused(msg)
}

// onHold reports whether the certificate is on hold and nothing shows it
// revoked for good, and when the data saying so is next updated, zero when it
// does not say.
func onHold(m validate.Certificate, read *readings) (held bool, next time.Time) {
	s, c := m.Revocation, m.Certificate
	if c == nil || s.Status != validate.RevocationRevoked || !s.HasReason || s.Reason != pkix.ReasonCertificateHold {
		return false, next
	}
	later := func(t time.Time) {
		if t.After(next) {
			next = t
		}
	}
	// The status carries the reason of the earliest revocation, so a hold may
	// stand in front of a later revocation that no update lifts.
	for _, l := range s.CRLs {
		entry, ok := read.lookup(l, c)
		if !ok {
			continue
		}
		switch reason, has, err := entry.Reason(); {
		case err != nil || !has:
			return false, time.Time{}
		case reason == pkix.ReasonCertificateHold:
			later(l.NextUpdate)
		case reason != pkix.ReasonRemoveFromCRL:
			return false, time.Time{}
		}
	}
	for _, b := range s.OCSP {
		for _, a := range b.Responses {
			if a.Status != pkix.OCSPRevoked || a.CertID.SerialNumber.Cmp(c.SerialNumber) != 0 {
				continue
			}
			if !a.HasReason || a.Reason != pkix.ReasonCertificateHold {
				return false, time.Time{}
			}
			later(a.NextUpdate)
		}
	}
	return true, next
}

// held returns the evidence's view of a certificate of a report.
func (v *standardValidator) held(c *pkix.Certificate) *certificate {
	if c == nil {
		return nil
	}
	for _, x := range v.ev.certs {
		if bytes.Equal(x.raw, c.Raw) {
			return x
		}
	}
	return readCertificate(c.Raw)
}

// judgeFindings says why a path was not accepted, leaving revocation aside.
func judgeFindings(report *validate.Report, leaf *pkix.Certificate, at time.Time) (ChainStatus, SubIndication) {
	status, sub := ChainUnknown, SubIndication("")
	for _, f := range report.Findings {
		if f.Outcome == validate.Warned || f.Rule == validate.RuleRevocation {
			continue
		}
		var s SubIndication
		switch f.Rule {
		case validate.RuleValidity:
			s = OutOfBoundsNoProof
			if f.Position == 0 && at.Before(leaf.NotBefore) {
				s = NotYetValid
			}
		case validate.RuleAlgorithm:
			s = CryptoConstraintsFailure
		case validate.RulePathBuilding, validate.RuleSignature, validate.RuleTrustAnchor, validate.RuleLimit:
			s = NoCertificateChainFound
		default:
			s = ChainConstraintsFailure
		}
		if f.Rule != validate.RuleValidity && f.Outcome == validate.Failed {
			status = ChainUntrusted
		}
		if sub == "" {
			sub = s
		}
	}
	if sub == "" {
		sub = NoCertificateChainFound
	}
	return status, sub
}
