package ocsp_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/ocsp"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
	"recursiveai.org/go/onecrypto/policy"
)

func setup(t testing.TB) (*pkix.Identity, *pkix.Certificate, *ocsp.Responder) {
	t.Helper()
	ca, err := pkix.NewCA("Example Root")
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := ca.IssueTLSServer("www.example.com")
	if err != nil {
		t.Fatal(err)
	}
	r := &ocsp.Responder{Issuer: ca.Certificate, Key: ca.PrivateKey,
		Status: func(context.Context, pkix.OCSPCertID) (*ocsp.CertificateStatus, error) {
			return &ocsp.CertificateStatus{Status: pkix.OCSPGood, NextUpdate: time.Now().Add(time.Hour)}, nil
		}}
	return ca, leaf.Certificate, r
}

func answer(t testing.TB, r *ocsp.Responder, c *pkix.Certificate, nonce []byte) []byte {
	t.Helper()
	q, err := ocsp.CreateRequest(r.Issuer, []*pkix.Certificate{c}, &ocsp.RequestOptions{Nonce: nonce})
	if err != nil {
		t.Fatal(err)
	}
	out, err := r.Respond(context.Background(), q, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestVerify(t *testing.T) {
	ca, leaf, r := setup(t)
	nonce := ocsp.NewNonce()
	response := answer(t, r, leaf, nonce)

	got, err := ocsp.Verify(response, leaf, ca.Certificate, &ocsp.VerifyOptions{Nonce: nonce})
	if err != nil || got.Status != validate.RevocationGood {
		t.Fatal(got.Status, err)
	}
	if _, err := ocsp.Verify(response, leaf, ca.Certificate, &ocsp.VerifyOptions{Nonce: ocsp.NewNonce()}); !errors.Is(err, onecrypto.ErrTampered) {
		t.Errorf("another nonce: %v", err)
	}
	other, _, _ := setup(t)
	if got, err := ocsp.Verify(response, leaf, other.Certificate, nil); err == nil || got.Status == validate.RevocationGood {
		t.Errorf("another issuer: %v %v", got.Status, err)
	}
	later := &ocsp.VerifyOptions{Time: time.Now().Add(48 * time.Hour)}
	if got, err := ocsp.Verify(response, leaf, ca.Certificate, later); err == nil || got.Status == validate.RevocationGood {
		t.Errorf("stale: %v %v", got.Status, err)
	}
	// No changed octet may turn into another accepted answer.
	original, err := pkix.ParseOCSPResponse(response, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := range response {
		changed := append([]byte(nil), response...)
		changed[i] ^= 1
		if _, err := ocsp.Verify(changed, leaf, ca.Certificate, nil); err != nil {
			continue
		}
		p, err := pkix.ParseOCSPResponse(changed, nil)
		if err != nil || string(p.Basic.RawTBS) != string(original.Basic.RawTBS) {
			t.Fatalf("octet %d changed and the answer is still accepted", i)
		}
	}
	for n := range response {
		if _, err := ocsp.Verify(response[:n], leaf, ca.Certificate, nil); err == nil {
			t.Fatalf("truncated to %d octets and accepted", n)
		}
	}
}

func FuzzRespond(f *testing.F) {
	_, leaf, r := setup(f)
	q, err := ocsp.CreateRequest(r.Issuer, []*pkix.Certificate{leaf}, &ocsp.RequestOptions{Nonce: ocsp.NewNonce()})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(q)
	f.Fuzz(func(t *testing.T, request []byte) {
		out, _ := r.Respond(context.Background(), request, time.Time{})
		if _, err := pkix.ParseOCSPResponse(out, nil); err != nil {
			t.Fatal(err)
		}
	})
}

func FuzzParsePrepared(f *testing.F) {
	ca, leaf, _ := setup(f)
	p, err := ocsp.PrepareRequest(ca.Certificate, []*pkix.Certificate{leaf},
		&ocsp.RequestOptions{SignerCertificate: ca.Certificate})
	if err != nil {
		f.Fatal(err)
	}
	state, err := p.MarshalBinary()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(state)
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := ocsp.ParsePrepared(data, policy.Limits{})
		if err != nil {
			return
		}
		if _, err := p.MarshalBinary(); err != nil {
			t.Fatal(err)
		}
	})
}

func Example() {
	ca, err := pkix.NewCA("Example Root")
	if err != nil {
		log.Fatal(err)
	}
	server, err := ca.IssueTLSServer("www.example.com")
	if err != nil {
		log.Fatal(err)
	}
	responder := &ocsp.Responder{Issuer: ca.Certificate, Key: ca.PrivateKey,
		Status: func(context.Context, pkix.OCSPCertID) (*ocsp.CertificateStatus, error) {
			return &ocsp.CertificateStatus{Status: pkix.OCSPGood}, nil
		}}

	nonce := ocsp.NewNonce()
	request, err := ocsp.CreateRequest(ca.Certificate, []*pkix.Certificate{server.Certificate},
		&ocsp.RequestOptions{Nonce: nonce})
	if err != nil {
		log.Fatal(err)
	}
	response, err := responder.Respond(context.Background(), request, time.Time{})
	if err != nil {
		log.Fatal(err)
	}
	status, err := ocsp.Verify(response, server.Certificate, ca.Certificate, &ocsp.VerifyOptions{Nonce: nonce})
	fmt.Println(status.Status, err)
	// Output: good <nil>
}
