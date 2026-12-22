package ades

// This file builds certification paths and reads revocation data. It is all
// that the verdicts know about those, behind the validator interface.

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"slices"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/pkix"
)

// validator is what the verdicts need of path building, revocation checking
// and time-stamp checking.
type validator interface {
	// path judges a certificate and the path to a trust anchor.
	path(leaf *certificate, q pathQuery) pathResult
	// token checks a time-stamp token and the signature on it, not its
	// authority's path.
	token(der []byte) (*token, error)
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

// clockSkew is how far in the future an issuer's clock may be.
const clockSkew = 5 * time.Minute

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
	// verification, or an earlier one that a time-stamp proves.
	at      time.Time
	purpose purpose
	// embedded restricts revocation data to what the signature carries, of
	// any age: it asks what the signature holds, not what is true now.
	embedded bool
}

type pathResult struct {
	chain []*certificate
	// x509Chain is the path as crypto/x509 built it.
	x509Chain []*x509.Certificate
	status    ChainStatus
	// sub and err say why status is not ChainTrusted or revocation not good.
	sub        SubIndication
	err        error
	revocation RevocationStatus
	revokedAt  time.Time
	// crls and ocsps are the data that settled the status of the path.
	crls  []*crlItem
	ocsps []*ocspItem
}

type standardValidator struct {
	opts  *VerifyOptions
	ev    *evidence
	roots *x509.CertPool
}

func newValidator(opts *VerifyOptions, ev *evidence) *standardValidator {
	v := &standardValidator{opts: opts, ev: ev}
	if len(opts.Roots) > 0 {
		v.roots = x509.NewCertPool()
		for _, c := range opts.Roots {
			v.roots.AddCert(c)
		}
	}
	return v
}

func (v *standardValidator) path(leaf *certificate, q pathQuery) pathResult {
	r := pathResult{status: ChainUnknown, sub: NoCertificateChainFound}
	if v.roots == nil {
		r.status, r.err = ChainNotChecked, refused("no trust anchors")
		return r
	}
	if leaf.x == nil {
		r.err = unsupported("no path can be built for this certificate")
		return r
	}
	// RFC 5280 section 4.2.1.3: a key usage extension must allow signing.
	if u := leaf.x.KeyUsage; u != 0 && u&(x509.KeyUsageDigitalSignature|x509.KeyUsageContentCommitment) == 0 {
		r.status, r.sub, r.err = ChainUntrusted, ChainConstraintsFailure, refused("the key usage of the certificate does not allow signing")
		return r
	}
	intermediates := x509.NewCertPool()
	for _, c := range v.ev.certs {
		if c.x != nil {
			intermediates.AddCert(c.x)
		}
	}
	usage := x509.ExtKeyUsageAny
	if q.purpose == forTimestamping {
		usage = x509.ExtKeyUsageTimeStamping
	}
	build := func(at time.Time) ([][]*x509.Certificate, error) {
		return leaf.x.Verify(x509.VerifyOptions{Roots: v.roots, Intermediates: intermediates, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{usage}})
	}
	chains, err := build(q.at)
	if err != nil {
		if q.at.Before(leaf.x.NotBefore) || q.at.After(leaf.x.NotAfter) {
			if _, e := build(leaf.x.NotBefore.Add(time.Second)); e == nil {
				r.sub = OutOfBoundsNoProof
			}
		}
		r.err = errs.Wrap(errs.ErrPolicy, "ades: certificate not trusted", err)
		return r
	}
	rank := map[RevocationStatus]int{RevocationGood: 0, RevocationUnknown: 1, RevocationRevoked: 2}
	best := pathResult{}
	for i, chain := range chains {
		if i == maxPaths {
			break
		}
		p := v.revocation(chain, q)
		if best.chain == nil || rank[p.revocation] < rank[best.revocation] {
			best = p
		}
		if best.revocation == RevocationGood {
			break
		}
	}
	return best
}

// revocation establishes the status of every certificate of a path below its
// anchor.
func (v *standardValidator) revocation(chain []*x509.Certificate, q pathQuery) pathResult {
	r := pathResult{x509Chain: chain, status: ChainTrusted, revocation: RevocationGood}
	for _, x := range chain {
		c := v.ev.addCertificate(x.Raw)
		if c == nil {
			c = readCertificate(x.Raw)
		}
		if c == nil {
			r.status, r.sub, r.err = ChainUnknown, NoCertificateChainFound, unsupported("certificate of the path not readable")
			r.revocation = RevocationUnknown
			return r
		}
		r.chain = append(r.chain, c)
	}
	for i := 0; i+1 < len(r.chain); i++ {
		s := v.status(r.chain[i], r.chain[i+1], q)
		switch {
		case s.status == RevocationRevoked:
			r.revocation, r.revokedAt = RevocationRevoked, s.revokedAt
			r.sub = RevokedNoProof
			if i > 0 {
				r.sub = RevokedCANoProof
			}
			r.err = refused("a certificate of the path is revoked")
		case s.status == RevocationUnknown && r.revocation == RevocationGood:
			r.revocation, r.sub = RevocationUnknown, RevocationDataNotYetObtained
			r.err = refused("no usable revocation data for a certificate of the path")
		}
		if s.crl != nil {
			r.crls = append(r.crls, s.crl)
		}
		if s.ocsp != nil {
			r.ocsps = append(r.ocsps, s.ocsp)
		}
	}
	return r
}

type certStatus struct {
	status    RevocationStatus
	revokedAt time.Time
	crl       *crlItem
	ocsp      *ocspItem
}

// usable reports whether an answer that no certificate is revoked says so for
// the instant at: it is current now, or it was issued after at.
func (v *standardValidator) usable(thisUpdate, nextUpdate time.Time, q pathQuery) bool {
	now := v.opts.Time
	if thisUpdate.After(now.Add(clockSkew)) {
		return false
	}
	if q.embedded || !thisUpdate.Before(q.at) {
		return true
	}
	if nextUpdate.IsZero() {
		return now.Sub(thisUpdate) <= 24*time.Hour
	}
	return !now.After(nextUpdate.Add(clockSkew))
}

var (
	oidDeltaCRL            = asn1.ObjectIdentifier{2, 5, 29, 27}
	oidIssuingDistribution = asn1.ObjectIdentifier{2, 5, 29, 28}
	oidOCSPSigning         = x509.ExtKeyUsageOCSPSigning
)

// status looks up one certificate. Revocation in any authentic data wins over
// every statement that it is good. A revocation after q.at does not count
// against what a time-stamp shows to be older.
func (v *standardValidator) status(c, issuer *certificate, q pathQuery) certStatus {
	var out certStatus
	revoked := func(at time.Time, crl *crlItem, ocsp *ocspItem) {
		// Only a time-stamp can show that something is older than a
		// revocation: at the time of verification every revocation counts.
		if at.After(q.at) && q.at.Before(v.opts.Time) {
			if out.status == RevocationUnknown {
				out = certStatus{status: RevocationGood, crl: crl, ocsp: ocsp}
			}
			return
		}
		if out.status != RevocationRevoked || at.Before(out.revokedAt) {
			out = certStatus{status: RevocationRevoked, revokedAt: at, crl: crl, ocsp: ocsp}
		}
	}
	for _, o := range v.ev.ocsps {
		if q.embedded && !o.embedded {
			continue
		}
		// The responder is checked once, and only for a response that speaks
		// of this certificate.
		checked, authentic := false, false
		for _, s := range o.basic.Responses {
			if !s.CertID.Matches(c.full, issuer.full) {
				continue
			}
			if !checked {
				checked, authentic = true, v.responder(o.basic, issuer)
			}
			if !authentic {
				break
			}
			switch s.Status {
			case pkix.OCSPRevoked:
				revoked(s.RevokedAt, nil, o)
			case pkix.OCSPGood:
				if out.status == RevocationUnknown && v.usable(s.ThisUpdate, s.NextUpdate, q) {
					out = certStatus{status: RevocationGood, ocsp: o}
				}
			}
		}
	}
	for _, item := range v.ev.crls {
		l := item.list
		if q.embedded && !item.embedded || !l.Issuer.Match(c.full.Issuer) || !signsCRLs(issuer) {
			continue
		}
		if _, err := l.VerifySignature(issuer.full.PublicKey, &pkix.VerifyOptions{Policy: v.opts.Policy, At: v.opts.Time}); err != nil {
			continue
		}
		if e, ok := l.Lookup(c.full.Issuer, c.full.SerialNumber); ok {
			// removeFromCRL lifts a hold (RFC 5280 section 5.3.1).
			if reason, present, err := e.Reason(); err != nil || !present || reason != 8 {
				revoked(e.RevocationDate, item, nil)
			}
			continue
		}
		// A list of a part of the certificates, or of changes only, does not
		// show that one is not revoked, nor does one issued after the
		// certificate expired (RFC 5280 sections 5.2 and 3.3).
		_, delta := l.Extensions.Find(oidDeltaCRL)
		_, partial := l.Extensions.Find(oidIssuingDistribution)
		if delta || partial || len(l.UnknownCritical()) > 0 || c.x != nil && l.ThisUpdate.After(c.x.NotAfter) {
			continue
		}
		if out.status == RevocationUnknown && v.usable(l.ThisUpdate, l.NextUpdate, q) {
			out = certStatus{status: RevocationGood, crl: item}
		}
	}
	return out
}

func signsCRLs(c *certificate) bool {
	usage, present, err := c.full.KeyUsage()
	return err == nil && (!present || usage&x509.KeyUsageCRLSign != 0)
}

// responder reports whether the response is signed by the issuer or by a
// responder the issuer certified for the purpose (RFC 6960 section 4.2.2.2).
func (v *standardValidator) responder(b *pkix.OCSPBasicResponse, issuer *certificate) bool {
	o := &pkix.VerifyOptions{Policy: v.opts.Policy, At: v.opts.Time}
	if b.NamesResponder(issuer.full) {
		if _, err := b.VerifySignature(issuer.full.PublicKey, o); err == nil {
			return true
		}
	}
	if issuer.x == nil {
		return false
	}
	for _, c := range v.ev.certs {
		if c.x == nil || !b.NamesResponder(c.full) || !slices.Contains(c.x.ExtKeyUsage, oidOCSPSigning) {
			continue
		}
		if b.ProducedAt.Before(c.x.NotBefore) || b.ProducedAt.After(c.x.NotAfter) ||
			!bytes.Equal(c.x.RawIssuer, issuer.x.RawSubject) || c.x.CheckSignatureFrom(issuer.x) != nil {
			continue
		}
		if _, err := b.VerifySignature(c.full.PublicKey, o); err == nil {
			return true
		}
	}
	return false
}
