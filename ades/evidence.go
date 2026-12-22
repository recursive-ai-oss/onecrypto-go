package ades

// This file holds the evidence at hand for a signature and asks package
// pkix/validate about certification paths.

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"slices"
	"time"

	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
)

// validator is what the verdicts need of path building, revocation checking
// and time-stamp checking.
type validator interface {
	// path judges a certificate and the path to a trust anchor.
	path(leaf *certificate, q pathQuery) pathResult
	// token checks a time-stamp token, the signature on it and that it is over
	// covered, under the algorithms accepted at at. It does not judge the
	// path of the authority. The token is returned with the error when only
	// its imprint is wrong.
	token(der, covered []byte, at time.Time) (*token, error)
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

// certificate is one certificate as received. x is nil when crypto/x509
// cannot read it.
type certificate struct {
	raw  []byte
	full *pkix.Certificate
	x    *x509.Certificate
	key  crypto.PublicKey
}

func readCertificate(der []byte) *certificate {
	full, err := pkix.ParseCertificate(der)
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
	raw      []byte
	list     *pkix.CRL
	embedded bool
}

type ocspItem struct {
	raw      []byte // the OCSPResponse
	basic    *pkix.OCSPBasicResponse
	embedded bool
}

// evidence is the certificates and revocation data at hand for one signature.
type evidence struct {
	certs []*certificate
	crls  []*crlItem
	ocsps []*ocspItem
	size  int
}

// addCertificate returns the certificate of the encoding, adding it when new.
// What cannot be read, or is over the limits, is left out: evidence that is
// not used can only make a verdict weaker.
func (e *evidence) addCertificate(der []byte) *certificate {
	for _, c := range e.certs {
		if bytes.Equal(c.raw, der) {
			return c
		}
	}
	if len(e.certs) >= maxCertificates || e.size+len(der) > maxEvidenceBytes {
		return nil
	}
	c := readCertificate(der)
	if c != nil {
		e.size += len(der)
		e.certs = append(e.certs, c)
	}
	return c
}

func (e *evidence) addCRL(der []byte, embedded bool) {
	for _, c := range e.crls {
		if bytes.Equal(c.raw, der) {
			c.embedded = c.embedded || embedded
			return
		}
	}
	if len(e.crls) >= maxRevocations || e.size+len(der) > maxEvidenceBytes {
		return
	}
	if list, err := pkix.ParseCRL(der); err == nil {
		e.size += len(der)
		e.crls = append(e.crls, &crlItem{raw: list.Raw, list: list, embedded: embedded})
	}
}

func (e *evidence) addOCSP(der []byte, embedded bool) {
	for _, o := range e.ocsps {
		if bytes.Equal(o.raw, der) {
			o.embedded = o.embedded || embedded
			return
		}
	}
	if len(e.ocsps) >= maxRevocations || e.size+len(der) > maxEvidenceBytes {
		return
	}
	r, err := pkix.ParseOCSPResponse(der)
	if err != nil || r.Status != pkix.OCSPSuccessful || r.Basic == nil {
		return
	}
	e.size += len(der)
	e.ocsps = append(e.ocsps, &ocspItem{raw: r.Raw, basic: r.Basic, embedded: embedded})
	for _, c := range r.Basic.Certificates {
		e.addCertificate(c.Raw)
	}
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
	// crls, ocsps and signers are what settled the status of the path.
	crls    []*crlItem
	ocsps   []*ocspItem
	signers []*certificate
}

type standardValidator struct {
	opts    *VerifyOptions
	ev      *evidence
	anchors []validate.Anchor // of VerifyOptions.Roots
}

func newValidator(opts *VerifyOptions, ev *evidence) *standardValidator {
	v := &standardValidator{opts: opts, ev: ev}
	if opts.TrustedLists == nil {
		for _, c := range opts.Roots {
			if p, err := pkix.FromX509(c); err == nil {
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
	if v.opts.TrustedLists == nil && len(v.opts.Roots) == 0 {
		r.status, r.err = ChainNotChecked, refused("no trust anchors")
		return r
	}
	// RFC 5280 section 4.2.1.3: a key usage extension must allow signing.
	usage, present, err := leaf.full.KeyUsage()
	if err != nil || present && usage&(x509.KeyUsageDigitalSignature|x509.KeyUsageContentCommitment) == 0 {
		r.status, r.sub, r.err = ChainUntrusted, ChainConstraintsFailure, refused("the key usage of the certificate does not allow signing")
		return r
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
			o.CRLs = append(o.CRLs, c.list)
			crls[c.list] = c
		}
	}
	ocsps := map[*pkix.OCSPBasicResponse]*ocspItem{}
	for _, x := range v.ev.ocsps {
		if !q.embedded || x.embedded {
			o.OCSP = append(o.OCSP, x.basic)
			ocsps[x.basic] = x
		}
	}
	// The report says all that the error does.
	report, verdictErr := validate.Validate(leaf.full, o)
	if len(report.Chain) == 0 {
		r.err = verdictErr
		return r
	}
	complete := true
	for _, m := range report.Chain {
		c := v.held(m.Certificate)
		if c == nil {
			r.status, r.err = ChainUnknown, unsupported("certificate of the path not readable")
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
	for i, m := range report.Chain[:len(report.Chain)-1] {
		s := m.Revocation
		switch {
		case s.Status == validate.Revoked:
			if r.revocation != RevocationRevoked {
				r.revocation, r.revokedAt = RevocationRevoked, s.At
				if r.status == ChainTrusted {
					r.sub = RevokedNoProof
					if i > 0 {
						r.sub = RevokedCANoProof
					}
					r.err = refused("a certificate of the path is revoked")
				}
			}
		case s.Status == validate.Unknown && r.revocation == RevocationGood:
			r.revocation = RevocationUnknown
			if r.status == ChainTrusted {
				r.sub, r.err = RevocationDataNotYetObtained, refused("no usable revocation data for a certificate of the path")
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
	return r
}

// held returns the evidence's view of a certificate of a report.
func (v *standardValidator) held(c *pkix.Certificate) *certificate {
	if c == nil {
		return nil
	}
	if x := v.ev.addCertificate(c.Raw); x != nil {
		return x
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
