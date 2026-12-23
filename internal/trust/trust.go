// Package trust holds what the verifying packages share in deciding trust: the
// two forms a caller's certificates come in, and path validation for one of
// several purposes.
package trust

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"slices"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
)

// Certificates returns the certificates of whichever list is set, read again
// from their encodings so that nothing depends on fields set by hand. A caller
// gives a list as x509 or as pkix, the form that also holds keys crypto/x509
// cannot, never both. An x509 certificate the lossless model cannot read is
// left out, which gives it no trust. field names the option in errors.
func Certificates(field string, std []*x509.Certificate, model []*pkix.Certificate) ([]*pkix.Certificate, error) {
	if len(std) > 0 && len(model) > 0 {
		return nil, errs.New(errs.ErrFormat, "onecrypto: set "+field+" or PKIX"+field+", not both")
	}
	var out []*pkix.Certificate
	for _, c := range std {
		if c == nil {
			continue
		}
		if p, err := pkix.FromX509(c); err == nil {
			out = append(out, p)
		}
	}
	for _, c := range model {
		if c == nil || len(c.Raw) == 0 {
			return nil, errs.New(errs.ErrFormat, "onecrypto: malformed certificate in PKIX"+field)
		}
		p, err := pkix.ParseCertificate(c.Raw, nil)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// usageOIDs names the purposes of crypto/x509 (RFC 5280 4.2.1.12).
var usageOIDs = map[x509.ExtKeyUsage]asn1.ObjectIdentifier{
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

// Validate validates c for any one of the purposes asked for. No purposes, or
// x509.ExtKeyUsageAny among them, asks for none. Of the reports, the one that
// comes closest to being accepted is returned.
func Validate(c *pkix.Certificate, o *validate.Options, usages []x509.ExtKeyUsage) *validate.Report {
	if len(usages) == 0 || slices.Contains(usages, x509.ExtKeyUsageAny) {
		report, _ := validate.Validate(c, o)
		return report
	}
	var best *validate.Report
	rank := 0
	for _, u := range usages {
		oid, ok := usageOIDs[u]
		if !ok {
			continue
		}
		with := *o
		with.ExtKeyUsage = oid
		report, err := validate.Validate(c, &with)
		next := 1
		switch {
		case err == nil:
			return report
		case errors.Is(err, validate.ErrRevocationUnknown):
			next = 2
		}
		if next > rank {
			best, rank = report, next
		}
	}
	if best == nil {
		return noPurpose(c, o)
	}
	return best
}

// noPurpose is the report when no usage asked for is one known here: nothing
// can be trusted, but the path is built so that a revocation is still reported.
func noPurpose(c *pkix.Certificate, o *validate.Options) *validate.Report {
	found, _ := validate.Validate(c, o)
	return &validate.Report{
		Chain: found.Chain, Revocation: found.Revocation, Time: found.Time,
		Findings: []validate.Finding{{
			Rule: validate.RuleExtKeyUsage, Outcome: validate.Failed,
			Reason: "no purpose asked for is known", Reference: "RFC 5280 4.2.1.12",
		}},
	}
}
