package cms

// Trust in a signer certificate, decided by package pkix/validate.

import (
	"crypto/x509"
	"encoding/asn1"
	"slices"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
	"recursiveai.org/go/onecrypto/policy"
)

// extendedUsageOIDs names the purposes of crypto/x509 (RFC 5280 4.2.1.12).
var extendedUsageOIDs = map[x509.ExtKeyUsage]asn1.ObjectIdentifier{
	x509.ExtKeyUsageServerAuth:                     {1, 3, 6, 1, 5, 5, 7, 3, 1},
	x509.ExtKeyUsageClientAuth:                     {1, 3, 6, 1, 5, 5, 7, 3, 2},
	x509.ExtKeyUsageCodeSigning:                    {1, 3, 6, 1, 5, 5, 7, 3, 3},
	x509.ExtKeyUsageEmailProtection:                {1, 3, 6, 1, 5, 5, 7, 3, 4},
	x509.ExtKeyUsageIPSECEndSystem:                 {1, 3, 6, 1, 5, 5, 7, 3, 5},
	x509.ExtKeyUsageIPSECTunnel:                    {1, 3, 6, 1, 5, 5, 7, 3, 6},
	x509.ExtKeyUsageIPSECUser:                      {1, 3, 6, 1, 5, 5, 7, 3, 7},
	x509.ExtKeyUsageTimeStamping:                   {1, 3, 6, 1, 5, 5, 7, 3, 8},
	x509.ExtKeyUsageOCSPSigning:                    {1, 3, 6, 1, 5, 5, 7, 3, 9},
	x509.ExtKeyUsageMicrosoftServerGatedCrypto:     {1, 3, 6, 1, 4, 1, 311, 10, 3, 3},
	x509.ExtKeyUsageNetscapeServerGatedCrypto:      {2, 16, 840, 1, 113730, 4, 1},
	x509.ExtKeyUsageMicrosoftCommercialCodeSigning: {1, 3, 6, 1, 4, 1, 311, 2, 1, 22},
	x509.ExtKeyUsageMicrosoftKernelCodeSigning:     {1, 3, 6, 1, 4, 1, 311, 61, 1, 1},
}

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
	if len(o.Roots) > 0 && len(o.PKIXRoots) > 0 || len(o.Intermediates) > 0 && len(o.PKIXIntermediates) > 0 {
		return nil, errBothForms
	}
	roots, err := bothForms(o.Roots, o.PKIXRoots)
	if err != nil || len(roots) == 0 {
		return nil, err
	}
	intermediates, err := bothForms(o.Intermediates, o.PKIXIntermediates)
	if err != nil {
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
		Policy:        v.policy,
		Limits:        o.PathLimits,
		// Every signer and countersigner draws on this.
		Budget: validate.NewBudget(o.PathLimits.MaxSignatures, o.PathLimits.MaxSearchSteps),
	}
	// What the message carries is untrusted: the validator checks the
	// signature and dates of each list and response. One that cannot be read
	// says nothing.
	t.options.EmbeddedCRLs, t.options.EmbeddedOCSP = sd.RevocationData(v.limits)
	return t, nil
}

// bothForms returns the certificates of whichever list is set, parsed from
// their encodings. One the lossless model cannot read is left out, which
// gives it no trust.
func bothForms(std []*x509.Certificate, model []*pkix.Certificate) ([]*pkix.Certificate, error) {
	var out []*pkix.Certificate
	for _, c := range std {
		if p, err := pkix.FromX509(c); err == nil {
			out = append(out, p)
		}
	}
	for _, c := range model {
		p, err := reparsed(c)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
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
	usages := v.opts.KeyUsages
	if slices.Contains(usages, x509.ExtKeyUsageAny) {
		usages = nil
	}
	var report *validate.Report
	if len(usages) == 0 {
		report, _ = validate.Validate(c, &v.trust.options)
	}
	for _, u := range usages {
		oid, ok := extendedUsageOIDs[u]
		if !ok {
			continue
		}
		o := v.trust.options
		o.ExtKeyUsage = oid
		if r, err := validate.Validate(c, &o); err == nil || report == nil {
			report = r
			if err == nil {
				break
			}
		}
	}
	// No usage asked for is one this package knows: nothing can be trusted.
	if report == nil {
		report = &validate.Report{}
	}
	v.trust.reports[string(c.Raw)] = report
	return report
}

// checkChain fills in the trust and revocation parts of r.
func (v *verifier) checkChain(r *SignerResult) {
	r.Chain, r.Chains, r.ChainError = ChainNotChecked, nil, nil
	r.Revocation, r.PathReport = RevocationUnknown, nil
	if err := v.keyUsage(r.PKIXCertificate); err != nil {
		r.Chain, r.ChainError = ChainUntrusted, err
		return
	}
	report := v.validate(r.PKIXCertificate)
	r.PathReport = report
	switch report.Revocation {
	case validate.Good:
		r.Revocation = RevocationGood
	case validate.Revoked:
		r.Revocation = RevocationRevoked
	}
	if err := report.Err(); err != nil {
		r.Chain = ChainUntrusted
		if report.Verdict == validate.Indeterminate {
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
