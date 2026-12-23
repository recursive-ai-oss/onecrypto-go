package ocsp_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/ocsp"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
)

// delegate makes r answer with a certificate its issuer made for the purpose.
func delegate(t *testing.T, ca *pkix.Identity, r *ocsp.Responder) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := pkix.NewPublicKeyInfo(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	name, err := pkix.ParseNameString("CN=Responder")
	if err != nil {
		t.Fatal(err)
	}
	purpose, err := pkix.ExtendedKeyUsageExtension([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 9}})
	if err != nil {
		t.Fatal(err)
	}
	usage, err := pkix.KeyUsageExtension(x509.KeyUsageDigitalSignature)
	if err != nil {
		t.Fatal(err)
	}
	r.Certificate, err = pkix.CreateCertificate(&pkix.CertificateTemplate{Subject: name, PublicKey: public,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		Extensions: pkix.Extensions{purpose, usage}}, ca.Certificate, ca.PrivateKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Key = key
}

func TestVerifyBadSignature(t *testing.T) {
	for _, name := range []string{"issuer", "delegated", "trusted"} {
		ca, leaf, r := setup(t)
		o := &ocsp.VerifyOptions{Validate: &validate.Options{Revocation: validate.RequireNone}}
		if name != "issuer" {
			delegate(t, ca, r)
		}
		if name == "trusted" {
			o.TrustedResponders = []*pkix.Certificate{r.Certificate}
		}
		raw, err := r.Respond(context.Background(), request(t, r, leaf), time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ocsp.Verify(raw, leaf, ca.Certificate, o); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		parsed, err := pkix.ParseOCSPResponse(raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		signature := parsed.Basic.Signature
		bad := bytes.Clone(raw)
		bad[bytes.Index(raw, signature)+len(signature)-1] ^= 1
		got, err := ocsp.Verify(bad, leaf, ca.Certificate, o)
		if !errors.Is(err, onecrypto.ErrTampered) || errors.Is(err, validate.ErrRevocationUnknown) ||
			got.Status != validate.RevocationUnknown || !got.BadSignature {
			t.Errorf("%s: %v %v", name, got.Status, err)
		}
		// Nothing is said about another certificate, whatever the signature.
		other, err := ca.IssueTLSServer("other.example.com")
		if err != nil {
			t.Fatal(err)
		}
		stale := *o
		stale.Time = time.Now().Add(2 * time.Hour)
		for what, err := range map[string]error{
			"another certificate": second(ocsp.Verify(bad, other.Certificate, ca.Certificate, o)),
			"a stale response":    second(ocsp.Verify(raw, leaf, ca.Certificate, &stale)),
		} {
			if !errors.Is(err, validate.ErrRevocationUnknown) || errors.Is(err, onecrypto.ErrTampered) {
				t.Errorf("%s: %s: %v", name, what, err)
			}
		}
	}
}

func second(_ validate.Revocation, err error) error { return err }

func request(t *testing.T, r *ocsp.Responder, c *pkix.Certificate) []byte {
	t.Helper()
	q, err := ocsp.CreateRequest(r.Issuer, []*pkix.Certificate{c}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return q
}
