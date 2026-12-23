package pkix_test

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"
	"os"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/pkix"
)

func TestOCSPFromOpenSSL(t *testing.T) {
	ca, leaf := certificate(t, "ca.der"), certificate(t, "leaf.der")
	req, err := pkix.ParseOCSPRequest(fixture(t, "ocsp-req.der"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(req.Requests) != 1 || !req.Requests[0].CertID.Matches(leaf, ca) || req.Requests[0].CertID.Matches(ca, ca) {
		t.Fatal("certificate identifier")
	}
	if _, err := req.VerifySignature(leaf.PublicKey, nil); err != nil {
		t.Fatal(err)
	}
	mine, err := pkix.NewCertID(crypto.SHA1, leaf, ca)
	if err != nil || !bytes.Equal(mine.Raw, req.Requests[0].CertID.Raw) {
		t.Fatalf("%x\n%x %v", mine.Raw, req.Requests[0].CertID.Raw, err)
	}

	resp, err := pkix.ParseOCSPResponse(fixture(t, "ocsp-resp.der"), nil)
	if err != nil {
		t.Fatal(err)
	}
	b := resp.Basic
	if resp.Status != pkix.OCSPSuccessful || b == nil || len(b.Responses) != 1 {
		t.Fatal(resp.Status)
	}
	s := b.Responses[0]
	if s.Status != pkix.OCSPRevoked || !s.HasReason || s.Reason != pkix.ReasonKeyCompromise || !s.CertID.Matches(leaf, ca) || s.NextUpdate.IsZero() {
		t.Fatal(s)
	}
	if !b.NamesResponder(ca) || b.NamesResponder(leaf) {
		t.Fatal("responder")
	}
	if _, err := b.VerifySignature(ca.PublicKey, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := b.VerifySignature(leaf.PublicKey, nil); !errors.Is(err, onecrypto.ErrTampered) {
		t.Fatal(err)
	}
}

func TestMalformedOCSP(t *testing.T) {
	for _, name := range []string{"ocsp-req.der", "ocsp-resp.der"} {
		raw := fixture(t, name)
		parse := func(data []byte) error {
			if name == "ocsp-req.der" {
				_, err := pkix.ParseOCSPRequest(data, nil)
				return err
			}
			_, err := pkix.ParseOCSPResponse(data, nil)
			return err
		}
		for i := range len(raw) {
			if err := parse(raw[:i]); !errors.Is(err, onecrypto.ErrFormat) {
				t.Fatal(name, i, err)
			}
		}
		if err := parse(append(bytes.Clone(raw), 0)); !errors.Is(err, onecrypto.ErrFormat) {
			t.Fatal(name, "trailing data:", err)
		}
	}
	// An error status carries no response; success must.
	if r, err := pkix.ParseOCSPResponse([]byte{0x30, 3, 10, 1, 3}, nil); err != nil || r.Status != pkix.OCSPTryLater {
		t.Fatal(r, err)
	}
	if _, err := pkix.ParseOCSPResponse([]byte{0x30, 3, 10, 1, 0}, nil); !errors.Is(err, onecrypto.ErrFormat) {
		t.Fatal(err)
	}
}

func FuzzParseOCSP(f *testing.F) {
	f.Add(fixture(f, "ocsp-req.der"))
	f.Add(fixture(f, "ocsp-resp.der"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if r, err := pkix.ParseOCSPRequest(data, nil); err == nil {
			readAll(r.Extensions)
			if _, err := pkix.ParseOCSPRequest(r.Raw, nil); err != nil {
				t.Fatal(err)
			}
		}
		if r, err := pkix.ParseOCSPResponse(data, nil); err == nil {
			if _, err := pkix.ParseOCSPResponse(r.Raw, nil); err != nil {
				t.Fatal(err)
			}
		}
		pkix.ParseOCSPBasicResponse(data, nil)
	})
}

func ExampleParseOCSPResponse() {
	data, err := os.ReadFile("testdata/ocsp-resp.der")
	if err != nil {
		panic(err)
	}
	resp, err := pkix.ParseOCSPResponse(data, nil)
	if err != nil {
		panic(err)
	}
	fmt.Println(resp.Status, resp.Basic.Responses[0].Status)
	// Output: successful revoked
}
