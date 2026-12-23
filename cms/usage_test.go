package cms_test

import (
	"crypto/x509"
	"errors"
	"slices"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/pkix"
)

// Without named usages a signer is judged for e-mail: the certificate of a TLS
// server does not sign mail.
func TestDefaultKeyUsage(t *testing.T) {
	ca, err := pkix.CreateCA("Root")
	if err != nil {
		t.Fatal(err)
	}
	server, err := ca.IssueTLSServer("www.example.org")
	if err != nil {
		t.Fatal(err)
	}
	mail, err := ca.IssueSigner("ann@example.org")
	if err != nil {
		t.Fatal(err)
	}
	verify := func(id *pkix.Identity, usages ...x509.ExtKeyUsage) (*cms.SignerResult, error) {
		msg, err := cms.SignBytes([]byte("a letter"), []cms.Signer{{PKIXCertificate: id.Certificate, Key: id.PrivateKey}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, res, err := cms.VerifyBytes(msg, &cms.VerifyOptions{PKIXRoots: []*pkix.Certificate{ca.Certificate}, KeyUsages: usages, AllowUnknownRevocation: true})
		return res.Signers[0], err
	}
	if s, err := verify(server); !errors.Is(err, onecrypto.ErrPolicy) || s.Trusted() {
		t.Error("server certificate signs mail:", err)
	}
	for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageAny} {
		if _, err := verify(server, usage); err != nil {
			t.Error(usage, err)
		}
	}
	s, err := verify(mail)
	if err != nil || !slices.Equal(s.EmailAddresses(), []string{"ann@example.org"}) {
		t.Error("mail:", err, s.EmailAddresses())
	}
}
