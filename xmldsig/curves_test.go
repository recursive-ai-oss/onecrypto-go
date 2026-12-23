package xmldsig_test

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"strings"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/ed448"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/xmldsig"
)

func TestBrainpoolAndEd448(t *testing.T) {
	var keys []crypto.Signer
	for _, c := range []*brainpool.Curve{brainpool.P256r1(), brainpool.P384r1(), brainpool.P512r1()} {
		k, err := brainpool.GenerateKey(c, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
	}
	_, ed, err := ed448.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys = append(keys, ed)
	ca, err := pkix.CreateCA("signer")
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		cert, err := pkix.CreateRoot(ca.Certificate.Subject, k, time.Now().Add(-time.Hour), 30, nil)
		if err != nil {
			t.Fatal(err)
		}
		out, err := xmldsig.Sign([]byte(`<a><b>text</b></a>`), xmldsig.Signer{Key: k, PKIXCertificate: cert}, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := xmldsig.Verify(out, &xmldsig.VerifyOptions{Keys: []crypto.PublicKey{k.Public()}})
		if err != nil {
			t.Fatalf("%T: %v", k, err)
		}
		if res.Signatures[0].Key == nil {
			t.Fatal("no key")
		}
		// The key comes from the certificate in KeyInfo.
		res, err = xmldsig.Verify(out, &xmldsig.VerifyOptions{SignatureOnly: true})
		if err != nil || res.Signatures[0].PKIXCertificate == nil {
			t.Fatalf("%T from KeyInfo: %v", k, err)
		}
		changed := strings.Replace(string(out), ">text<", ">tExt<", 1)
		if _, err := xmldsig.Verify([]byte(changed), &xmldsig.VerifyOptions{SignatureOnly: true}); !errors.Is(err, onecrypto.ErrTampered) {
			t.Fatalf("%T changed: %v", k, err)
		}
		// A certificate the standard library cannot read has no chain to trust.
		if _, err := x509.ParseCertificate(cert.Raw); err != nil {
			anchor := ca.Certificate
			x, _ := anchor.X509()
			_, err := xmldsig.Verify(out, &xmldsig.VerifyOptions{Roots: []*x509.Certificate{x}, AllowUnknownRevocation: true})
			if err == nil {
				t.Fatal("trusted without a path")
			}
		}
	}
}

func TestReaderLimits(t *testing.T) {
	doc := []byte(`<a xmlns:p="urn:p" xmlns:q="urn:q" v="123456">abcdefgh</a>`)
	for _, l := range []xmldsig.Limits{{MaxNamespaces: 1}, {MaxValueLength: 5}} {
		if _, err := xmldsig.Parse(doc, l); !errors.Is(err, onecrypto.ErrLimit) {
			t.Errorf("%+v: %v", l, err)
		}
	}
	if _, err := xmldsig.Parse(doc, xmldsig.Limits{MaxNamespaces: 2, MaxValueLength: 8}); err != nil {
		t.Error(err)
	}
}

func TestDuplicateIDs(t *testing.T) {
	doc := []byte(`<a><b Id="x">1</b><c Id="x">2</c><d Id="x"/><e Id="y">3</e></a>`)
	if _, err := xmldsig.Parse(doc, xmldsig.Limits{}); !errors.Is(err, onecrypto.ErrFormat) {
		t.Fatal(err)
	}
	d, err := xmldsig.Parse(doc, xmldsig.Limits{AllowDuplicateIDs: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := d.ElementByID("x"); ok {
		t.Error("an ambiguous ID was found")
	}
	if _, ok := d.ElementByID("y"); !ok {
		t.Error("y not found")
	}
	s := ecSigner(t)
	for _, uri := range []string{"#x", "#xpointer(id('x'))"} {
		_, err := xmldsig.SignDocument(d, s, &xmldsig.SignOptions{References: []xmldsig.SignReference{{URI: uri}}})
		if !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("%s: %v", uri, err)
		}
	}
}
