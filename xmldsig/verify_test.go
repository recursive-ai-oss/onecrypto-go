package xmldsig_test

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"errors"
	"os"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/xmldsig"
)

func read(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/xmlsec1/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func certificate(t testing.TB, name string) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(read(t, name))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func resolver(files map[string][]byte) xmldsig.Resolver {
	return func(uri string) (xmldsig.External, error) {
		b, ok := files[uri]
		if !ok {
			return xmldsig.External{}, os.ErrNotExist
		}
		return xmldsig.External{Data: b}, nil
	}
}

// The signatures another implementation made.
func TestXMLSec1(t *testing.T) {
	files := map[string][]byte{"data.bin": read(t, "data.bin")}
	for name, cert := range map[string]string{
		"enveloped-rsa-sha256.xml": "rsa.der", "enveloped-rsa-sha1.xml": "rsa.der",
		"enveloping-ecdsa-p256.xml": "ec.der", "detached-rsa-pss.xml": "rsa.der",
	} {
		c := certificate(t, cert)
		opts := &xmldsig.VerifyOptions{Keys: []crypto.PublicKey{c.PublicKey}, Resolver: resolver(files)}
		res, err := xmldsig.Verify(read(t, name), opts)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		s := res.Signatures[0]
		if !s.Trusted() || !s.CallerKey || len(s.References) != 1 || !s.References[0].Valid {
			t.Errorf("%s: %+v", name, s)
		}
		if weak := len(s.Warnings) > 0; weak != strings.Contains(name, "sha1") {
			t.Errorf("%s: warnings %v", name, s.Warnings)
		}
		// The same through a chain to the certificate.
		res, err = xmldsig.Verify(read(t, name), &xmldsig.VerifyOptions{Roots: []*x509.Certificate{c}, Certificates: []*x509.Certificate{c}, AllowUnknownRevocation: true, Resolver: resolver(files)})
		if err != nil || res.Signatures[0].Chain != xmldsig.ChainTrusted || res.Signatures[0].Revocation != xmldsig.RevocationUnknown {
			t.Errorf("%s with roots: %v", name, err)
		}
	}
}

func TestTrust(t *testing.T) {
	doc := read(t, "enveloped-rsa-sha256.xml")
	rsa, ec := certificate(t, "rsa.der"), certificate(t, "ec.der")
	for name, c := range map[string]struct {
		opts *xmldsig.VerifyOptions
		want error
	}{
		"nil options":       {nil, xmldsig.ErrNoTrustAnchors},
		"certificates only": {&xmldsig.VerifyOptions{Certificates: []*x509.Certificate{rsa}}, xmldsig.ErrNoTrustAnchors},
		"wrong key":         {&xmldsig.VerifyOptions{Keys: []crypto.PublicKey{ec.PublicKey}}, onecrypto.ErrWrongKey},
		"other root":        {&xmldsig.VerifyOptions{Roots: []*x509.Certificate{ec}, Certificates: []*x509.Certificate{rsa}}, onecrypto.ErrPolicy},
		"unknown key type":  {&xmldsig.VerifyOptions{Keys: []crypto.PublicKey{"key"}}, onecrypto.ErrWrongKey},
		"empty policy":      {&xmldsig.VerifyOptions{SignatureOnly: true, Certificates: []*x509.Certificate{rsa}, Policy: &policy.Policy{}}, onecrypto.ErrPolicy},
	} {
		if _, err := xmldsig.Verify(doc, c.opts); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// KeyInfo is used only for the signature alone or towards a root.
	for name, opts := range map[string]*xmldsig.VerifyOptions{"signature only": {SignatureOnly: true}, "root": {Roots: []*x509.Certificate{rsa}, AllowUnknownRevocation: true}} {
		res, err := xmldsig.Verify(doc, opts)
		if err != nil || res.Signatures[0].CallerKey || !res.Signatures[0].Certificate.Equal(rsa) {
			t.Errorf("%s: %v", name, err)
		}
	}
	weak := read(t, "enveloped-rsa-sha1.xml")
	if _, err := xmldsig.Verify(weak, &xmldsig.VerifyOptions{Keys: []crypto.PublicKey{rsa.PublicKey}, Policy: policy.Strict()}); !errors.Is(err, onecrypto.ErrPolicy) {
		t.Error(err)
	}
}

// Every single flipped bit and every truncation of a signed document is
// refused, or changes nothing that is signed.
func TestDamage(t *testing.T) {
	for name, cert := range map[string]string{"enveloped-rsa-sha256.xml": "rsa.der", "enveloping-ecdsa-p256.xml": "ec.der"} {
		doc := read(t, name)
		opts := &xmldsig.VerifyOptions{Keys: []crypto.PublicKey{certificate(t, cert).PublicKey}}
		good, err := xmldsig.Verify(doc, opts)
		if err != nil {
			t.Fatal(err)
		}
		signed := func(r *xmldsig.Result) string {
			s := r.Signatures[0]
			return string(s.SignedInfo) + string(s.References[0].Data)
		}
		for i := range doc {
			for bit := range 8 {
				bad := bytes.Clone(doc)
				bad[i] ^= 1 << bit
				if res, err := xmldsig.Verify(bad, opts); err == nil && signed(res) != signed(good) {
					t.Fatalf("%s: bit %d of octet %d changed what is signed and was accepted", name, bit, i)
				}
			}
		}
		for i := range len(bytes.TrimRight(doc, "\n")) {
			if _, err := xmldsig.Verify(doc[:i], opts); err == nil {
				t.Fatalf("%s: accepted when cut to %d octets", name, i)
			}
		}
	}
}

func FuzzVerify(f *testing.F) {
	for _, name := range []string{"enveloped-rsa-sha256.xml", "enveloped-rsa-sha1.xml", "enveloping-ecdsa-p256.xml", "detached-rsa-pss.xml"} {
		f.Add(read(f, name))
	}
	keys := []crypto.PublicKey{certificate(f, "rsa.der").PublicKey, certificate(f, "ec.der").PublicKey}
	limits := xmldsig.Limits{MaxSize: 1 << 16, MaxNodes: 1 << 12, MaxReferences: 16, MaxSignatures: 4, MaxDigested: 1 << 20}
	f.Fuzz(func(t *testing.T, data []byte) {
		d, err := xmldsig.Parse(data, limits)
		if err != nil {
			return
		}
		opts := &xmldsig.VerifyOptions{Keys: keys, SignatureOnly: true,
			Resolver: resolver(map[string][]byte{"data.bin": []byte("detached content\n")})}
		res, err := d.Verify(opts)
		if err != nil {
			categories := []error{onecrypto.ErrFormat, onecrypto.ErrWrongKey, onecrypto.ErrTampered, onecrypto.ErrUnsupported, onecrypto.ErrLimit, onecrypto.ErrPolicy}
			for _, c := range categories {
				if errors.Is(err, c) {
					return
				}
			}
			t.Fatalf("error without a category: %v", err)
		}
		// What verified verifies again from the octets.
		if _, err := xmldsig.Verify(res.Document.Bytes(), opts); err != nil {
			t.Fatalf("second verification: %v", err)
		}
	})
}
