package ades

import (
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
)

// A certificate that may not sign stays untrusted for that reason when a
// certificate of its path cannot be read, here an anchor without one.
func TestUnfitWithUnreadablePath(t *testing.T) {
	ca, err := pkix.NewCA("Root")
	if err != nil {
		t.Fatal(err)
	}
	usage, err := pkix.KeyUsageExtension(x509.KeyUsageKeyAgreement)
	if err != nil {
		t.Fatal(err)
	}
	c, err := pkix.CreateCertificate(&pkix.CertificateTemplate{
		Subject: ca.Certificate.Subject, PublicKey: ca.Certificate.PublicKey, Extensions: pkix.Extensions{usage},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}, ca.Certificate, ca.PrivateKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	o := (&VerifyOptions{Time: time.Now().Add(time.Minute), PKIXRoots: []*pkix.Certificate{ca.Certificate}}).clone()
	v := newValidator(&o, &evidence{})
	v.anchors = []validate.Anchor{{Name: ca.Certificate.Subject, PublicKey: ca.Certificate.PublicKey}}
	p := v.path(readCertificate(c.Raw), pathQuery{at: o.Time, purpose: forSigning})
	if p.status != ChainUntrusted || p.sub != ChainConstraintsFailure || !errors.Is(p.err, onecrypto.ErrPolicy) {
		t.Error(p.status, p.sub, p.err)
	}
}
