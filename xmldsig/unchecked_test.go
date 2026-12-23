package xmldsig_test

import (
	"errors"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
	"recursiveai.org/go/onecrypto/xmldsig"
)

func TestRevocationUnknownOnlyWhenAlone(t *testing.T) {
	ca, err := pkix.CreateCA("Root")
	if err != nil {
		t.Fatal(err)
	}
	other, err := pkix.CreateCA("Other")
	if err != nil {
		t.Fatal(err)
	}
	id, err := ca.IssueSigner("signer@example.org")
	if err != nil {
		t.Fatal(err)
	}
	signed := []byte(sign(t, `<doc><v>1</v></doc>`, xmldsig.Signer{Key: id.PrivateKey, PKIXCertificate: id.Certificate}, nil))
	opts := &xmldsig.VerifyOptions{PKIXRoots: []*pkix.Certificate{ca.Certificate}}

	res, err := xmldsig.Verify(signed, opts)
	if !errors.Is(err, validate.ErrRevocationUnknown) {
		t.Fatal("not checked:", err)
	}
	if s := res.Signatures[0]; !s.Valid || s.Trusted() || s.Chain != xmldsig.ChainRevocationUnknown || s.PKIXCertificate == nil || len(s.Chains) != 0 {
		t.Error("not checked:", s.Valid, s.Chain)
	}
	crl, err := ca.Revoke(0)
	if err != nil {
		t.Fatal(err)
	}
	checked := *opts
	checked.CRLs = []*pkix.CRL{crl}
	if res, err := xmldsig.Verify(signed, &checked); err != nil || res.Signatures[0].Revocation != xmldsig.RevocationGood || len(res.Signatures[0].Chains) != 1 {
		t.Error("with a list:", err)
	}
	if crl, err = ca.Revoke(0, id.Certificate); err != nil {
		t.Fatal(err)
	}
	checked.CRLs, checked.AllowUnknownRevocation = []*pkix.CRL{crl}, true
	if _, err := xmldsig.Verify(signed, &checked); err == nil || errors.Is(err, validate.ErrRevocationUnknown) {
		t.Error("revoked:", err)
	}
	if _, err := xmldsig.Verify([]byte(strings.Replace(string(signed), "<v>1<", "<v>2<", 1)), opts); !errors.Is(err, onecrypto.ErrTampered) || errors.Is(err, validate.ErrRevocationUnknown) {
		t.Error("changed:", err)
	}
	_, err = xmldsig.Verify(signed, &xmldsig.VerifyOptions{PKIXRoots: []*pkix.Certificate{other.Certificate}})
	if !errors.Is(err, onecrypto.ErrPolicy) || errors.Is(err, validate.ErrRevocationUnknown) {
		t.Error("untrusted:", err)
	}
	// An element that is not signed comes before a status not checked.
	doc, err := xmldsig.Parse(signed, xmldsig.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	uncovered := *opts
	uncovered.MustCover = []xmldsig.Element{doc.Signatures()[0]}
	_, err = doc.Verify(&uncovered)
	if !errors.Is(err, xmldsig.ErrNotCovered) || errors.Is(err, validate.ErrRevocationUnknown) {
		t.Error("not covered:", err)
	}
}
