package cms

import (
	"crypto/x509"
	"slices"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/pkix"
)

// A certificate can be given as an *x509.Certificate or, for the keys
// crypto/x509 cannot hold (Brainpool, Ed448, X448), as a *pkix.Certificate.

// errBothForms is for a certificate, or a list of them, given both ways.
var errBothForms = errs.New(errs.ErrFormat, "cms: give a certificate as x509 or as pkix, not both")

// reparsed reads a caller's certificate again from its encoding, so that
// nothing depends on fields set by hand.
func reparsed(c *pkix.Certificate) (*pkix.Certificate, error) {
	if c == nil || len(c.Raw) == 0 {
		return nil, malformed("certificate")
	}
	return pkix.ParseCertificate(c.Raw, nil)
}

// certificateOf returns the certificate given in one of the two forms, or nil
// when neither is.
func certificateOf(x *x509.Certificate, p *pkix.Certificate) (*pkix.Certificate, error) {
	switch {
	case x != nil && p != nil:
		return nil, errBothForms
	case p != nil:
		return reparsed(p)
	case x != nil:
		return pkix.FromX509(x)
	}
	return nil, nil
}

// emailAddresses reads the addresses a certificate is issued to (RFC 8550 3).
func emailAddresses(c *pkix.Certificate) []string {
	var out []string
	add := func(s string) {
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	if names, err := c.Extensions.SubjectAltNames(); err == nil {
		for _, n := range names {
			if n.Kind == pkix.RFC822Name {
				add(n.Text)
			}
		}
	}
	for _, rdn := range c.Subject.RDNs {
		for _, a := range rdn {
			if a.Type.Equal(pkix.OIDEmailAddress) {
				if s, err := a.Text(); err == nil {
					add(s)
				}
			}
		}
	}
	return out
}
