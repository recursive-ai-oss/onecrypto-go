package pkcs12

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"os"
	"slices"
	"testing"
	"time"
)

// A local key identifier does not pair a key with another key's certificate.
func TestCertificateOfAnotherKey(t *testing.T) {
	certificate := func() (*ecdsa.PrivateKey, *x509.Certificate) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
		raw, err := x509.CreateCertificate(rand.Reader, template, template, &k.PublicKey, k)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(raw)
		if err != nil {
			t.Fatal(err)
		}
		return k, c
	}
	key, own := certificate()
	_, other := certificate()
	f, err := New(key, other, []*x509.Certificate{own})
	if err != nil {
		t.Fatal(err)
	}
	if c := f.CertificateFor(f.Keys[0]); c == nil || !bytes.Equal(c.Raw, own.Raw) {
		t.Error("the identifier won over the public key")
	}
	f.Certificates = f.Certificates[:1]
	if f.CertificateFor(f.Keys[0]) != nil {
		t.Error("another key's certificate returned")
	}
}

func TestProtectionWarnings(t *testing.T) {
	for name, want := range map[string][]string{
		"openssl-legacy.p12":  {"3DES-CBC", "PBKDF2", "RC2-CBC", "SHA-1"},
		"openssl-default.p12": {"PBKDF2"}, // 2048 iterations
	} {
		data, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := Parse(data, []byte("secret"), nil)
		if err != nil {
			t.Fatal(name, err)
		}
		var got []string
		for _, d := range f.Warnings {
			got = append(got, string(d.Algorithm))
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: flagged %v, want %v", name, got, want)
		}
	}
}
