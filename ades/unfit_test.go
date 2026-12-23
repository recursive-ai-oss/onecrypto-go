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

// otherFault is a signer's certificate and what is wrong with it.
type otherFault struct {
	usage   x509.KeyUsage
	expired bool
	revoked bool
	sub     ades.SubIndication
	// The signer's certificate is on hold instead, and with compromised
	// a second list revokes it for good.
	held, compromised bool
}

// EN 319 102-1 section 5.2.6.4: a revocation is found in step 2, before the
// constraints of step 3 and the validity period of step 5.
func TestRevokedWithOtherFault(t *testing.T) {
	checkOtherFaults(t, map[string]otherFault{
		"unfit and revoked":   {x509.KeyUsageKeyAgreement, false, true, ades.RevokedNoProof, false, false},
		"expired and revoked": {x509.KeyUsageDigitalSignature, true, true, ades.RevokedNoProof, false, false},
		"expired and good":    {x509.KeyUsageDigitalSignature, true, false, ades.OutOfBoundsNoProof, false, false},
		// Step 2 c).
		"held":             {x509.KeyUsageDigitalSignature, false, true, ades.RevocationDataNotYetObtained, true, false},
		"unfit and held":   {x509.KeyUsageKeyAgreement, false, true, ades.RevocationDataNotYetObtained, true, false},
		"expired and held": {x509.KeyUsageDigitalSignature, true, true, ades.RevocationDataNotYetObtained, true, false},
		"held and revoked": {x509.KeyUsageDigitalSignature, false, true, ades.RevokedNoProof, true, true},
	})
}

func checkOtherFaults(t *testing.T, cases map[string]otherFault) {
	t.Helper()
	for name, c := range cases {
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
		reason := pkix.RevocationReason(1) // keyCompromise
		if c.held {
			reason = pkix.ReasonCertificateHold
		}
		crl, err := p.ca.Revoke(reason, named...)
		if err != nil {
			t.Fatal(err)
		}
		p.signer = xmldsig.Signer{Key: key, Certificate: certificate(t, leaf)}
		doc := p.sign(t, invoice, nil)
		// A list issued before the signing time would not be fresh.
		time.Sleep(1100 * time.Millisecond)
		if crl, err = p.ca.Revoke(reason, named...); err != nil {
			t.Fatal(err)
		}
		crls := []*pkix.CRL{crl}
		if c.compromised {
			// Listed with a later date than the hold.
			time.Sleep(1100 * time.Millisecond)
			final, err := p.ca.Revoke(1, named...)
			if err != nil {
				t.Fatal(err)
			}
			crls = append(crls, final)
		}
		s, err := one(t, doc, &ades.VerifyOptions{Roots: []*x509.Certificate{p.root}, CRLs: crls})
		if err == nil || s.Indication != ades.Indeterminate || (s.Chain == ades.ChainTrusted) != (c.usage == x509.KeyUsageDigitalSignature && !c.expired && c.revoked) || s.Revocation != want || s.SubIndication != c.sub {
			t.Error(name, s.Chain, s.Revocation, s.SubIndication, err)
		}
	}
}
