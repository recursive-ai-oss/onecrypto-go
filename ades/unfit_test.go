package ades_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/xmldsig"
)

// EN 319 102-1 section 5.2.6.4: a revocation is found in step 2, before the
// constraints of step 3 and the validity period of step 5.
func TestRevokedWithOtherFault(t *testing.T) {
	for name, c := range map[string]struct {
		usage   x509.KeyUsage
		expired bool
		revoked bool
		sub     ades.SubIndication
	}{
		"unfit and revoked":   {x509.KeyUsageKeyAgreement, false, true, ades.RevokedNoProof},
		"unfit and good":      {x509.KeyUsageKeyAgreement, false, false, ades.ChainConstraintsFailure},
		"expired and revoked": {x509.KeyUsageDigitalSignature, true, true, ades.RevokedNoProof},
		"expired and good":    {x509.KeyUsageDigitalSignature, true, false, ades.OutOfBoundsNoProof},
	} {
		p := newPKI(t)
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
		usage, err := pkix.KeyUsageExtension(c.usage)
		if err != nil {
			t.Fatal(err)
		}
		until := time.Now().Add(time.Hour)
		if c.expired {
			until = time.Now().Add(-time.Minute)
		}
		leaf, err := pkix.CreateCertificate(&pkix.CertificateTemplate{
			Subject: subject, PublicKey: public, SerialNumber: big.NewInt(77), Extensions: pkix.Extensions{usage},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: until,
		}, p.ca.Certificate, p.ca.PrivateKey, nil)
		if err != nil {
			t.Fatal(err)
		}
		var named []*pkix.Certificate
		want := ades.RevocationGood
		if c.expired {
			// A list issued after the expiry says nothing by its silence.
			want = ades.RevocationUnknown
		}
		if c.revoked {
			named, want = []*pkix.Certificate{leaf}, ades.RevocationRevoked
		}
		crl, err := p.ca.Revoke(1, named...)
		if err != nil {
			t.Fatal(err)
		}
		p.signer = xmldsig.Signer{Key: key, Certificate: certificate(t, leaf)}
		doc := p.sign(t, invoice, nil)
		// A list issued before the signing time would not be fresh.
		time.Sleep(1100 * time.Millisecond)
		if crl, err = p.ca.Revoke(1, named...); err != nil {
			t.Fatal(err)
		}
		s, err := one(t, doc, &ades.VerifyOptions{Roots: []*x509.Certificate{p.root}, CRLs: []*pkix.CRL{crl}})
		if err == nil || s.Chain == ades.ChainTrusted || s.Revocation != want || s.SubIndication != c.sub {
			t.Error(name, s.Chain, s.Revocation, s.SubIndication, err)
		}
	}
}
