package cms_test

import (
	"crypto/x509"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
)

// certify issues a certificate for the name and key of who under by.
func certify(t *testing.T, who, by issued, ca bool, usage x509.KeyUsage) *pkix.Certificate {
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
	c, err := pkix.CreateCertificate(&pkix.CertificateTemplate{
		Subject: who.c.Subject, PublicKey: public,
		NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(30 * time.Minute),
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
