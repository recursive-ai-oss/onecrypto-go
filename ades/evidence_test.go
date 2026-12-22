package ades_test

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/pkix"
)

// withRevocationValues adds unsigned revocation values to a signature.
func withRevocationValues(doc []byte, inner string) []byte {
	const open = `<x:UnsignedProperties xmlns:x="http://uri.etsi.org/01903/v1.3.2#"><x:UnsignedSignatureProperties><x:RevocationValues>`
	const end = `</x:RevocationValues></x:UnsignedSignatureProperties></x:UnsignedProperties>`
	return []byte(strings.Replace(string(doc), "</xades:QualifyingProperties>", open+inner+end+"</xades:QualifyingProperties>", 1))
}

func crlValues(lists ...[]byte) string {
	s := "<x:CRLValues>"
	for _, l := range lists {
		s += "<x:EncapsulatedCRLValue>" + base64.StdEncoding.EncodeToString(l) + "</x:EncapsulatedCRLValue>"
	}
	return s + "</x:CRLValues>"
}

// What a document carries must not take the room of what the caller gives.
func TestCallerRevocationIsNotCrowdedOut(t *testing.T) {
	p := newPKI(t)
	doc := p.sign(t, invoice, nil)
	revoked, err := p.ca.Revoke(1, p.id.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	other, err := pkix.CreateCA("Unrelated")
	if err != nil {
		t.Fatal(err)
	}
	lists := [][]byte{p.crl}
	for range 256 {
		c, err := other.Revoke(0)
		if err != nil {
			t.Fatal(err)
		}
		lists = append(lists, c.Raw)
	}
	stuffed := withRevocationValues(doc, crlValues(lists...))
	verify := &ades.VerifyOptions{Roots: []*x509.Certificate{p.root}, CRLs: [][]byte{revoked.Raw}}
	s, err := one(t, stuffed, verify)
	if err == nil || s.Revocation != ades.RevocationRevoked || s.SubIndication != ades.RevokedNoProof {
		t.Error("revoked signer:", s.Indication, s.SubIndication, s.Revocation)
	}
}

// Carried evidence that was not read leaves no "good" standing.
func TestUnreadEvidence(t *testing.T) {
	p := newPKI(t)
	doc := p.sign(t, invoice, nil)
	over := make([][]byte, 0, 257)
	other, err := pkix.CreateCA("Unrelated")
	if err != nil {
		t.Fatal(err)
	}
	for range 257 {
		c, err := other.Revoke(0)
		if err != nil {
			t.Fatal(err)
		}
		over = append(over, c.Raw)
	}
	for name, c := range map[string]struct {
		inner    string
		category error
	}{
		"unreadable list": {crlValues([]byte("junk")), onecrypto.ErrFormat},
		"not base64":      {"<x:CRLValues><x:EncapsulatedCRLValue>*</x:EncapsulatedCRLValue></x:CRLValues>", onecrypto.ErrFormat},
		"unreadable OCSP": {"<x:OCSPValues><x:EncapsulatedOCSPValue>AAAA</x:EncapsulatedOCSPValue></x:OCSPValues>", onecrypto.ErrFormat},
		"unknown kind":    {"<x:OtherValues/>", onecrypto.ErrUnsupported},
		"over the bound":  {crlValues(over...), onecrypto.ErrLimit},
		// A second list of values is read as the first is.
		"second values": {crlValues(p.crl) + crlValues([]byte("junk")), onecrypto.ErrFormat},
	} {
		s, err := one(t, withRevocationValues(doc, c.inner), p.trust())
		if s.Indication != ades.Indeterminate || s.Revocation != ades.RevocationUnknown || !errors.Is(err, c.category) {
			t.Error(name, s.Indication, s.Revocation, err)
		}
	}
	// A revocation that was found stands.
	revoked, err := p.ca.Revoke(1, p.id.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	v := &ades.VerifyOptions{Roots: []*x509.Certificate{p.root}, CRLs: [][]byte{revoked.Raw}}
	s, _ := one(t, withRevocationValues(doc, crlValues([]byte("junk"))), v)
	if s.Revocation != ades.RevocationRevoked {
		t.Error("revoked:", s.Revocation)
	}
}

func TestCallerEvidenceMustBeReadable(t *testing.T) {
	p := newPKI(t)
	doc := p.sign(t, invoice, nil)
	text := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: p.crl})
	for name, change := range map[string]func(*ades.VerifyOptions){
		"PEM list":        func(o *ades.VerifyOptions) { o.CRLs = append(o.CRLs, text) },
		"junk OCSP":       func(o *ades.VerifyOptions) { o.OCSPResponses = [][]byte{{1}} },
		"nil certificate": func(o *ades.VerifyOptions) { o.Certificates = []*x509.Certificate{nil} },
		"empty root":      func(o *ades.VerifyOptions) { o.Roots = append(o.Roots, &x509.Certificate{}) },
	} {
		o := p.trust()
		change(o)
		res, err := ades.VerifyXAdES(doc, o)
		if res != nil || !errors.Is(err, onecrypto.ErrFormat) {
			t.Error(name, err)
		}
	}
}
