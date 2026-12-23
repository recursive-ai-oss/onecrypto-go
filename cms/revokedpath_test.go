package cms_test

import (
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
)

// certify issues a certificate for the name and key of who under by.
func certify(t *testing.T, who, by issued, ca bool, usage x509.KeyUsage, life ...time.Duration) *pkix.Certificate {
	t.Helper()
	public, err := pkix.NewPublicKeyInfo(who.k.Public())
	if err != nil {
		t.Fatal(err)
	}
	constraints, err := pkix.BasicConstraints{CA: ca}.Extension()
	if err != nil {
		t.Fatal(err)
	}
	ku, err := pkix.KeyUsageExtension(usage)
	if err != nil {
		t.Fatal(err)
	}
	until := 30 * time.Minute
	if len(life) > 0 {
		until = life[0]
	}
	c, err := pkix.CreateCertificate(&pkix.CertificateTemplate{
		Subject: who.c.Subject, PublicKey: public,
		NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(until),
		Extensions: pkix.Extensions{constraints, ku},
	}, by.c, by.k, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// The list signer is certified under the second root only, so only the path to
// that root shows the signer revoked.
func TestRevokedOnAnotherPath(t *testing.T) {
	root := issueCert(t, nil, true, caUsage, time.Hour)
	other := issueCert(t, nil, true, caUsage, time.Hour)
	first := issueCert(t, &root, true, caUsage, time.Hour)
	second := certify(t, first, other, true, x509.KeyUsageCertSign)
	holder := issueCert(t, nil, false, x509.KeyUsageCRLSign, time.Hour)
	holder.c.Subject = first.c.Subject
	lists := issued{certify(t, holder, other, false, x509.KeyUsageCRLSign), holder.k}
	leaf := issueCert(t, &first, false, signs, time.Hour)

	for _, scope := range []validate.Scope{validate.RequireAll, validate.RequireNone} {
		_, res, err := cms.VerifyBytes(messageFrom(t, leaf), &cms.VerifyOptions{
			PKIXRoots:         []*pkix.Certificate{root.c, other.c},
			PKIXIntermediates: []*pkix.Certificate{first.c, second, lists.c},
			CRLs:              []*pkix.CRL{listBy(t, lists, leaf.c)},
			Revocation:        scope, AllowUnknownRevocation: true,
		})
		if res == nil || len(res.Signers) != 1 {
			t.Fatal(err)
		}
		if s := res.Signers[0]; err == nil || s.Trusted() || s.Chain != cms.ChainUntrusted || s.Revocation != cms.RevocationRevoked {
			t.Error(scope, s.Chain, s.Revocation, err)
		}
	}
}

// Certificates the message carries for the authority's key, ranked before the
// one whose path shows the revocation, use up the candidates of the search.
// The signer is then not trusted, though unknown statuses are allowed.
func TestPaddedSearchIsNotAccepted(t *testing.T) {
	root := issueCert(t, nil, true, caUsage, time.Hour)
	other := issueCert(t, nil, true, caUsage, time.Hour)
	first := issueCert(t, &root, true, caUsage, time.Hour)
	second := certify(t, first, other, true, x509.KeyUsageCertSign)
	holder := issueCert(t, nil, false, x509.KeyUsageCRLSign, time.Hour)
	holder.c.Subject = first.c.Subject
	lists := issued{certify(t, holder, other, false, x509.KeyUsageCRLSign), holder.k}
	leaf := issueCert(t, &first, false, signs, time.Hour)
	stranger := issueCert(t, nil, true, caUsage, time.Hour)
	var padding []*pkix.Certificate
	for range 64 {
		padding = append(padding, certify(t, first, stranger, true, x509.KeyUsageCertSign, 45*time.Minute))
	}
	signers := []cms.Signer{{PKIXCertificate: leaf.c, Key: leaf.k}}
	plain := messageFrom(t, leaf)
	padded, err := cms.SignBytes([]byte("a letter"), signers, &cms.SignOptions{PKIXCertificates: padding})
	if err != nil {
		t.Fatal(err)
	}
	opts := &cms.VerifyOptions{
		PKIXRoots:         []*pkix.Certificate{root.c, other.c},
		PKIXIntermediates: []*pkix.Certificate{first.c, second, lists.c},
		CRLs:              []*pkix.CRL{listBy(t, lists, leaf.c)},
		Revocation:        validate.RequireNone,
	}
	_, res, err := cms.VerifyBytes(plain, opts)
	if res == nil || len(res.Signers) != 1 || res.Signers[0].Revocation != cms.RevocationRevoked {
		t.Fatal("without padding:", err)
	}
	_, res, err = cms.VerifyBytes(padded, opts)
	if res == nil || len(res.Signers) != 1 {
		t.Fatal(err)
	}
	if s := res.Signers[0]; !errors.Is(err, validate.ErrRevocationUnknown) || s.Trusted() ||
		s.Chain != cms.ChainRevocationUnknown || s.Revocation != cms.RevocationUnknown || !s.PathReport.LimitReached {
		t.Error(s.Chain, s.Revocation, err)
	}
}
