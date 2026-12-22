package est

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"math/big"
	"net/http"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/pkcs8"
)

func TestServerKeyOfAnotherKind(t *testing.T) {
	p256, p384 := newKey(t), curveKey(t, elliptic.P384())
	rsa2048, rsa3072 := rsaKey(t, 2048), rsaKey(t, 3072)
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, x := range map[string]struct {
		asked, generated crypto.Signer
		accepted         bool
	}{
		"same curve":      {p256, newKey(t), true},
		"larger curve":    {p256, p384, true},
		"smaller curve":   {p384, p256, false},
		"same modulus":    {rsa2048, rsa2048, true},
		"larger modulus":  {rsa2048, rsa3072, true},
		"smaller modulus": {rsa3072, rsa2048, false},
		"EC for RSA":      {rsa2048, p256, false},
		"RSA for EC":      {p256, rsa2048, false},
		"Ed25519 for EC":  {p256, ed, false},
	} {
		c := client(keyServer(t, x.generated))
		csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{"a.test"}}, x.asked)
		if err != nil {
			t.Fatal(err)
		}
		r, err := c.ServerKeyGen(context.Background(), csr, nil)
		if x.accepted && err != nil || !x.accepted && (r != nil || !errors.Is(err, onecrypto.ErrTampered)) {
			t.Error(name, err)
		}
	}
}

func curveKey(t *testing.T, c elliptic.Curve) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func rsaKey(t *testing.T, bits int) *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// keyServer answers serverkeygen with the key and its certificate.
func keyServer(t *testing.T, key crypto.Signer) server {
	der, err := pkcs8.Marshal(key)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(4), DNSNames: []string{"a.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	raw, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), newKey(t))
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	certs, err := cms.CertificatesOnly([]*x509.Certificate{cert}, nil)
	if err != nil {
		t.Fatal(err)
	}
	body := "--x\r\nContent-Type: application/pkcs8\r\n\r\n" + base64.StdEncoding.EncodeToString(der) +
		"\r\n--x\r\nContent-Type: application/pkcs7-mime; smime-type=certs-only\r\n\r\n" +
		base64.StdEncoding.EncodeToString(certs) + "\r\n--x--\r\n"
	return func(*http.Request) (int, http.Header, []byte) {
		return 200, http.Header{"Content-Type": {"multipart/mixed; boundary=x"}}, []byte(body)
	}
}
