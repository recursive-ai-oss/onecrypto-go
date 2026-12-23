package xmldsig_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/xmldsig"
)

// A certificate that may not sign is still looked up in the lists.
func TestRevokedAndUnfit(t *testing.T) {
	ca, err := pkix.NewCA("Root")
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	subject, err := pkix.ParseNameString("CN=signer")
	if err != nil {
		t.Fatal(err)
	}
	public, err := pkix.NewPublicKeyInfo(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	usage, err := pkix.KeyUsageExtension(x509.KeyUsageKeyAgreement)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := pkix.CreateCertificate(&pkix.CertificateTemplate{
		Subject: subject, PublicKey: public, SerialNumber: big.NewInt(77), Extensions: pkix.Extensions{usage},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}, ca.Certificate, ca.PrivateKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	signed := []byte(sign(t, `<doc><v>1</v></doc>`, xmldsig.Signer{Key: key, PKIXCertificate: leaf}, nil))
	for _, revoked := range []bool{true, false} {
		var named []*pkix.Certificate
		want := xmldsig.RevocationGood
		if revoked {
			named, want = []*pkix.Certificate{leaf}, xmldsig.RevocationRevoked
		}
		crl, err := ca.Revoke(0, named...)
		if err != nil {
			t.Fatal(err)
		}
		res, err := xmldsig.Verify(signed, &xmldsig.VerifyOptions{PKIXRoots: []*pkix.Certificate{ca.Certificate}, CRLs: []*pkix.CRL{crl}})
		if res == nil || len(res.Signatures) != 1 {
			t.Fatal(err)
		}
		if s := res.Signatures[0]; err == nil || !s.Valid || s.Trusted() || s.Chain != xmldsig.ChainUntrusted || s.Revocation != want {
			t.Error(revoked, s.Chain, s.Revocation, err)
		}
	}
}
