package est

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	stdpkix "crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/online"
	"recursiveai.org/go/onecrypto/pkcs8"
	"recursiveai.org/go/onecrypto/policy"
)

type server func(r *http.Request) (int, http.Header, []byte)

func (s server) RoundTrip(r *http.Request) (*http.Response, error) {
	status, h, body := s(r)
	if h == nil {
		h = http.Header{}
	}
	return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)), Request: r}, nil
}

func client(s server) *Client {
	f := online.New(&online.Options{Transport: s, TransportChecksAddresses: true})
	return &Client{URL: "https://ca.test/.well-known/est", Fetcher: f}
}

func newKey(t testing.TB) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func issue(t testing.TB, names []string, key *ecdsa.PrivateKey, alg x509.SignatureAlgorithm) []byte {
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(3), DNSNames: names, SignatureAlgorithm: alg,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	parent := &x509.Certificate{Subject: stdpkix.Name{CommonName: "CA"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), newKey(t))
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := cms.CertificatesOnly([]*x509.Certificate{c}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(base64.StdEncoding.EncodeToString(msg))
}

func request(t testing.TB, key *ecdsa.PrivateKey) []byte {
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{"a.test"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return csr
}

func TestEnrollChecks(t *testing.T) {
	key, other := newKey(t), newKey(t)
	csr := request(t, key)
	for name, c := range map[string]struct {
		status int
		body   []byte
		want   error
	}{
		"issued":       {200, issue(t, []string{"a.test"}, key, 0), nil},
		"another key":  {200, issue(t, []string{"a.test"}, other, 0), onecrypto.ErrTampered},
		"another name": {200, issue(t, []string{"b.test"}, key, 0), onecrypto.ErrTampered},
		"empty":        {200, nil, onecrypto.ErrFormat},
		"not base64":   {200, []byte("<html>"), onecrypto.ErrFormat},
		"garbage":      {200, []byte("MIL//w=="), onecrypto.ErrFormat},
		"refused":      {401, nil, online.ErrRejected},
		"large":        {200, make([]byte, 2<<20), onecrypto.ErrLimit},
	} {
		cl := client(func(*http.Request) (int, http.Header, []byte) { return c.status, nil, c.body })
		_, err := cl.Enroll(context.Background(), csr)
		if c.want == nil && err != nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
}

func TestInsecureURLAndSecrets(t *testing.T) {
	sent := false
	c := client(func(*http.Request) (int, http.Header, []byte) { sent = true; return 403, nil, nil })
	c.Authorization = "Basic c2VjcmV0"
	_, err := c.CACertificates(context.Background())
	if err == nil || strings.Contains(err.Error(), "c2VjcmV0") {
		t.Fatalf("unexpected error %v", err)
	}
	sent = false
	c.URL = "http://ca.test/.well-known/est"
	if _, err := c.CACertificates(context.Background()); !errors.Is(err, onecrypto.ErrPolicy) || sent {
		t.Fatalf("http: %v, sent %v", err, sent)
	}
}

func TestPending(t *testing.T) {
	c := client(func(*http.Request) (int, http.Header, []byte) {
		return 202, http.Header{"Retry-After": {"120"}}, nil
	})
	r, err := c.Enroll(context.Background(), request(t, newKey(t)))
	var pending *PendingError
	if r != nil || !errors.As(err, &pending) || pending.RetryAfter != 2*time.Minute || len(pending.Request) == 0 || pending.Key != nil {
		t.Fatal(r, err)
	}
}

// A refusal carries the authority's reason.
func TestRefused(t *testing.T) {
	c := client(func(*http.Request) (int, http.Header, []byte) {
		return 400, nil, []byte("no such profile\r\n\x1b")
	})
	r, err := c.Enroll(context.Background(), request(t, newKey(t)))
	var refused *StatusError
	var fetch *online.Error
	if r != nil || !errors.As(err, &refused) || refused.Status != 400 || refused.Text != "no such profile" ||
		!errors.Is(err, online.ErrRejected) || !errors.As(err, &fetch) {
		t.Fatal(r, err)
	}
}

// keyGenReplies is a request, and replies to it that carry the key generated
// with a certificate for the key named.
func keyGenReplies(t *testing.T) (generated, other *ecdsa.PrivateKey, csr []byte, reply func(*ecdsa.PrivateKey, string) server) {
	generated, other = newKey(t), newKey(t)
	csr = request(t, newKey(t))
	der, err := pkcs8.Marshal(generated)
	if err != nil {
		t.Fatal(err)
	}
	reply = func(certKey *ecdsa.PrivateKey, tail string) server {
		body := "--x\r\nContent-Type: application/pkcs8\r\n\r\n" + base64.StdEncoding.EncodeToString(der) +
			"\r\n--x\r\nContent-Type: application/pkcs7-mime; smime-type=certs-only\r\n\r\n" +
			string(issue(t, []string{"a.test"}, certKey, 0)) + tail
		return func(*http.Request) (int, http.Header, []byte) {
			return 200, http.Header{"Content-Type": {"multipart/mixed; boundary=x"}}, []byte(body)
		}
	}
	return
}

func TestServerKeyGen(t *testing.T) {
	generated, other, csr, reply := keyGenReplies(t)
	r, err := client(reply(generated, "\r\n--x--\r\n")).ServerKeyGen(context.Background(), csr, nil)
	if want, _ := pkcs8.Marshal(generated); err != nil || !bytes.Equal(r.PrivateKey, want) {
		t.Fatal(err)
	}
	if _, err := client(reply(generated, "")).ServerKeyGen(context.Background(), csr, nil); !errors.Is(err, onecrypto.ErrFormat) {
		t.Error("unterminated:", err)
	}
	if _, err := client(reply(generated, "\r\n--x--\r\n")).ServerKeyGen(context.Background(), csr, &cms.RecipientKey{Key: other}); !errors.Is(err, onecrypto.ErrTampered) {
		t.Error("unencrypted:", err)
	}
}

func TestServerKeyGenEncrypted(t *testing.T) {
	generated, signer, recipient := newKey(t), newKey(t), newKey(t)
	csr := request(t, newKey(t))
	key, err := pkcs8.Marshal(generated)
	if err != nil {
		t.Fatal(err)
	}
	certificate := func(k *ecdsa.PrivateKey) *x509.Certificate {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: stdpkix.Name{CommonName: "x"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	var pkg der.Builder
	pkg.Sequence(func(b *der.Builder) { b.Raw(key) })
	content, err := pkg.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	signed, err := cms.SignBytes(content, []cms.Signer{{Certificate: certificate(signer), Key: signer}},
		&cms.SignOptions{ContentType: oidKeyPackage})
	if err != nil {
		t.Fatal(err)
	}
	to := certificate(recipient)
	envelope, err := cms.EncryptBytes(signed, []cms.Recipient{{Certificate: to}},
		&cms.EncryptOptions{Cipher: policy.AES256CBC})
	if err != nil {
		t.Fatal(err)
	}
	body := "--x\r\nContent-Type: application/pkcs7-mime; smime-type=server-generated-key\r\n\r\n" +
		base64.StdEncoding.EncodeToString(envelope) +
		"\r\n--x\r\nContent-Type: application/pkcs7-mime; smime-type=certs-only\r\n\r\n" +
		string(issue(t, []string{"a.test"}, generated, 0)) + "\r\n--x--\r\n"
	c := client(func(*http.Request) (int, http.Header, []byte) {
		return 200, http.Header{"Content-Type": {"multipart/mixed; boundary=x"}}, []byte(body)
	})
	r, err := c.ServerKeyGen(context.Background(), csr, &cms.RecipientKey{Certificate: to, Key: recipient})
	if err != nil {
		t.Fatal(err)
	}
	if !r.Encrypted || !bytes.Equal(r.PrivateKey, key) {
		t.Fatal("wrong key")
	}
}

func FuzzReplies(f *testing.F) {
	f.Add("multipart/mixed; boundary=x", []byte("--x\r\nContent-Type: application/pkcs8\r\n\r\nMAA=\r\n--x--\r\n"))
	f.Add("", issue(f, []string{"a.test"}, newKey(f), 0))
	f.Add("", []byte("MEEGCSqGSIb3DQEJBzASBgcqhkjOPQIBMQcGBSuBBAAi"))
	f.Add("", []byte{})
	f.Fuzz(func(t *testing.T, contentType string, body []byte) {
		parseKeyReply(contentType, body)
		if certs, err := certsOnly(body, 4); err == nil && (len(certs) == 0 || len(certs) > 4) {
			t.Fatal("certificate limits")
		}
		if a, err := parseAttributes(body); err == nil && len(a) > maxAttributes {
			t.Fatal("attribute limit")
		}
	})
}
