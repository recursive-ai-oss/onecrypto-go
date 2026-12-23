package cms

// Trust in a signer certificate, decided by package pkix/validate.

import (
	"crypto/x509"
	"errors"
	"slices"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/trust"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
	"recursiveai.org/go/onecrypto/policy"
)

// trustStore is what a verification validates signer certificates against.
type trustStore struct {
	options validate.Options
	// reports caches validation, which signers of one certificate share.
	reports map[string]*validate.Report
}

// newTrustStore gathers the anchors, the certificates that may complete a
// path and the revocation data, the caller's and the message's. It returns nil
// when the caller gave no anchors.
func (v *verifier) newTrustStore(sd *SignedData) (*trustStore, error) {
	o := &v.opts
	roots, err := trust.Certificates("Roots", o.Roots, o.PKIXRoots)
	if err != nil {
		return nil, err
	}
	intermediates, err := trust.Certificates("Intermediates", o.Intermediates, o.PKIXIntermediates)
	if err != nil || len(roots) == 0 {
		return nil, err
	}
	t := &trustStore{reports: map[string]*validate.Report{}}
	t.options = validate.Options{
		Anchors:       validate.Anchors(roots...),
		Intermediates: append(intermediates, sd.Certificates...),
		Time:          v.at,
		CRLs:          slices.Clone(o.CRLs),
		OCSP:          slices.Clone(o.OCSP),
		Revocation:    o.Revocation,

		AllowUnknownRevocation: o.AllowUnknownRevocation,
		Policy:                 v.policy,
		Limits:                 o.PathLimits,
		// Every signer and countersigner draws on this.
		Budget: validate.NewBudget(o.PathLimits.MaxSignatures, o.PathLimits.MaxSearchSteps),
	}
	// What the message carries is untrusted: the validator checks the
	// signature and dates of each list and response. One that cannot be read
	// says nothing.
	t.options.EmbeddedCRLs, t.options.EmbeddedOCSP = sd.RevocationData(v.limits)
	return t, nil
}

// RevocationData returns the CRLs and OCSP responses the message carries.
// Nothing vouches for them: whoever handles the message can add or remove
// them, so give them to a validator as embedded data, which it judges by their
// own signatures. One that cannot be read is left out. l sets the parsing
// limits.
func (sd *SignedData) RevocationData(l policy.Limits) (crls []*pkix.CRL, responses []*pkix.OCSPBasicResponse) {
	l = l.WithDefaults()
	for _, raw := range sd.CRLs {
		crl, response := revocationChoice(raw, l)
		if crl != nil {
			crls = append(crls, crl)
		}
		if response != nil {
			responses = append(responses, response)
		}
	}
	return crls, responses
}

// revocationChoice reads one RevocationInfoChoice (RFC 5652 10.2.1): a CRL,
// or an OCSP response in the other form of RFC 5940.
func revocationChoice(raw []byte, l policy.Limits) (*pkix.CRL, *pkix.OCSPBasicResponse) {
	e, err := der.Options{MaxElements: l.MaxElements}.Decode(raw)
	if err != nil {
		return nil, nil
	}
	if !e.IsContext(1) {
		crl, err := pkix.ParseCRL(raw, nil)
		if err != nil {
			return nil, nil
		}
		return crl, nil
	}
	f, err := e.ChildrenMax(2)
	if err != nil || len(f) != 2 || !isOID([][]byte{f[0].Raw}, oidRevocationOCSP) {
		return nil, nil
	}
	response, err := pkix.ParseOCSPResponse(f[1].Raw, nil)
	if err != nil {
		return nil, nil
	}
	return nil, response.Basic
}

// validate returns the report on c, for any one of the extended key usages
// asked for.
func (v *verifier) validate(c *pkix.Certificate) *validate.Report {
	if r, ok := v.trust.reports[string(c.Raw)]; ok {
		return r
	}
	report := trust.Validate(c, &v.trust.options, v.usages())
	v.trust.reports[string(c.Raw)] = report
	return report
}

// checkChain fills in the trust and revocation parts of r.
func (v *verifier) checkChain(r *SignerResult) {
	r.Chain, r.Chains, r.ChainError = ChainNotChecked, nil, nil
	r.Revocation, r.PathReport = RevocationUnknown, nil
	// A certificate that may not sign is refused below, but its path is built
	// all the same: a revocation must be reported whatever else is wrong.
	unfit := v.keyUsage(r.PKIXCertificate)
	report := v.validate(r.PKIXCertificate)
	r.PathReport = report
	switch report.Revocation {
	case validate.RevocationGood:
		r.Revocation = RevocationGood
	case validate.RevocationRevoked:
		r.Revocation = RevocationRevoked
	}
	if unfit != nil {
		r.Chain, r.ChainError = ChainUntrusted, unfit
		return
	}
	if err := report.Err(); err != nil {
		r.Chain = ChainUntrusted
		switch {
		case errors.Is(err, validate.ErrRevocationUnknown):
			r.Chain = ChainRevocationUnknown
		case report.Verdict == validate.Indeterminate:
			r.Chain = ChainUnknown
		}
		r.ChainError = errs.Wrap(errs.ErrPolicy, "cms: certificate not trusted", err)
		return
	}
	r.Chain = ChainTrusted
	path := make([]*x509.Certificate, 0, len(report.Chain))
	for _, member := range report.Chain {
		if member.Certificate == nil {
			return
		}
		x, err := member.Certificate.X509()
		if err != nil {
			return
		}
		path = append(path, x)
	}
	r.Chains = [][]*x509.Certificate{path}
}
