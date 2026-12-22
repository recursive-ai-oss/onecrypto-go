package scep

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/online"
	"recursiveai.org/go/onecrypto/pkix"
)

var keys = sync.OnceValue(func() []*rsa.PrivateKey {
	out := make([]*rsa.PrivateKey, 3)
	for i := range out {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		out[i] = k
	}
	return out
})

func certificate(t testing.TB, name string, key *rsa.PrivateKey) *pkix.Certificate {
	subject, err := pkix.ParseNameString("CN=" + name)
	if err != nil {
		t.Fatal(err)
	}
	info, err := pkix.NewPublicKeyInfo(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	c, err := pkix.CreateCertificate(&pkix.CertificateTemplate{Subject: subject, PublicKey: info,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}, nil, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// fault spoils one thing of the replies.
type fault struct {
	signer, transaction, nonce, otherKey, otherRecipient, noNonce bool
	status                                                        string
}

type authority struct {
	t     testing.TB
	ca    *pkix.Certificate
	fault fault
}

func (a *authority) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	switch r.URL.Query().Get("operation") {
	case "GetCACaps":
		body = []byte("POSTPKIOperation\nSHA-256\nAES\n")
	case "GetCACert":
		body = a.ca.Raw
	case "PKIOperation":
		data, _ := io.ReadAll(r.Body)
		body = a.reply(data)
	}
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)), Request: r}, nil
}

func (a *authority) reply(request []byte) []byte {
	t := a.t
	sd, err := cms.ParseSignedData(request, limits())
	if err != nil {
		t.Fatal(err)
	}
	s := sd.Signers[0]
	transaction, _ := single(s, oidTransactionID, der.TagPrintableString)
	nonce, _ := single(s, oidSenderNonce, der.TagOctetString)
	csrDER, _, err := cms.DecryptBytes(sd.Content, []cms.RecipientKey{{PKIXCertificate: a.ca, Key: keys()[0]}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pkix.ParseRequest(csrDER)
	if err != nil {
		t.Fatal(err)
	}
	info := csr.PublicKey
	if a.fault.otherKey {
		if info, err = pkix.NewPublicKeyInfo(keys()[2].Public()); err != nil {
			t.Fatal(err)
		}
	}
	issued, err := pkix.CreateCertificate(&pkix.CertificateTemplate{Subject: csr.Subject, PublicKey: info,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}, a.ca, keys()[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	var list der.Builder
	list.Sequence(func(b *der.Builder) {
		b.OID(cms.OIDSignedData)
		b.Explicit(0, func(b *der.Builder) {
			b.Sequence(func(b *der.Builder) {
				b.Int64(1)
				b.Set(func(*der.Builder) {})
				b.Sequence(func(b *der.Builder) { b.OID(cms.OIDData) })
				b.Constructed(der.ClassContext, 0, func(b *der.Builder) { b.Raw(issued.Raw) })
				b.Set(func(*der.Builder) {})
			})
		})
	})
	certs, err := list.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	to := sd.Certificates[0]
	toKey, err := to.PublicKey.Key()
	if err != nil {
		t.Fatal(err)
	}
	if a.fault.otherRecipient {
		to, toKey = certificate(t, "other", keys()[2]), keys()[2].Public()
	}
	content, err := envelope(certs, to, toKey.(*rsa.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if a.fault.transaction {
		transaction = "other"
	}
	if a.fault.nonce {
		nonce = "other"
	}
	status := a.fault.status
	if status == "" {
		status = "0"
	}
	var attributes []cms.Attribute
	add := func(id asn1.ObjectIdentifier, value func(*der.Builder)) {
		x, err := attribute(id, value)
		if err != nil {
			t.Fatal(err)
		}
		attributes = append(attributes, x)
	}
	add(oidMessageType, func(b *der.Builder) { b.PrintableString(certRep) })
	add(oidPKIStatus, func(b *der.Builder) { b.PrintableString(status) })
	add(oidTransactionID, func(b *der.Builder) { b.PrintableString(transaction) })
	if !a.fault.noNonce {
		add(oidRecipientNonce, func(b *der.Builder) { b.OctetString([]byte(nonce)) })
	}
	if status == "2" {
		add(oidFailInfo, func(b *der.Builder) { b.PrintableString("2") })
	}
	signer, key := a.ca, keys()[0]
	if a.fault.signer {
		signer, key = certificate(t, "CA", keys()[2]), keys()[2]
	}
	out, err := cms.SignBytes(content, []cms.Signer{{PKIXCertificate: signer, Key: key, Digest: crypto.SHA256,
		SignedAttributes: attributes}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func client(t testing.TB, f fault) *Client {
	a := &authority{t: t, ca: certificate(t, "CA", keys()[0]), fault: f}
	sum := sha256.Sum256(a.ca.Raw)
	return &Client{URL: "http://ca.test/scep", Fingerprint: sum[:],
		Fetcher: online.New(&online.Options{Transport: a, TransportChecksAddresses: true})}
}

func request(t testing.TB) ([]byte, *rsa.PrivateKey) {
	name, err := pkix.ParseNameString("CN=device")
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pkix.CreateRequest(&pkix.RequestTemplate{Subject: name}, keys()[1], nil)
	if err != nil {
		t.Fatal(err)
	}
	return csr.Raw, keys()[1]
}

func TestEnroll(t *testing.T) {
	csr, key := request(t)
	r, err := client(t, fault{}).Enroll(context.Background(), csr, key)
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != Success || r.Certificate == nil {
		t.Fatal(r.Status)
	}
	r, err = client(t, fault{status: "2"}).Enroll(context.Background(), csr, key)
	if err != nil || r.Status != Failure || r.FailInfo != "bad-request" || r.Certificate != nil {
		t.Fatal(r, err)
	}
	r, err = client(t, fault{status: "3"}).Enroll(context.Background(), csr, key)
	if err != nil || r.Status != Pending || r.Transaction == nil {
		t.Fatal(r, err)
	}
}

func TestReplyRefusals(t *testing.T) {
	csr, key := request(t)
	for name, c := range map[string]struct {
		f    fault
		want error
	}{
		"signer":          {fault{signer: true}, onecrypto.ErrTampered},
		"transaction":     {fault{transaction: true}, onecrypto.ErrTampered},
		"nonce":           {fault{nonce: true}, onecrypto.ErrTampered},
		"no nonce":        {fault{noNonce: true}, onecrypto.ErrFormat},
		"another key":     {fault{otherKey: true}, onecrypto.ErrTampered},
		"other recipient": {fault{otherRecipient: true}, onecrypto.ErrWrongKey},
		"status":          {fault{status: "7"}, onecrypto.ErrFormat},
	} {
		r, err := client(t, c.f).Enroll(context.Background(), csr, key)
		if r != nil || !errors.Is(err, c.want) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestFingerprint(t *testing.T) {
	c := client(t, fault{})
	c.Fingerprint = make([]byte, 32)
	if _, err := c.CACertificates(context.Background()); !errors.Is(err, onecrypto.ErrTampered) {
		t.Fatal(err)
	}
}

func FuzzReplies(f *testing.F) {
	f.Add([]byte{0x30, 0x80, 0x30, 0x80})
	f.Add([]byte("POSTPKIOperation\r\nSHA-256\r\n"))
	ca := certificate(f, "CA", keys()[0])
	f.Add(ca.Raw)
	list, err := cms.CertificatesOnly(nil, nil)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(list)
	f.Fuzz(func(t *testing.T, data []byte) {
		parseCapabilities(data)
		if certs, err := parseCACert(data); err == nil && (len(certs) == 0 || len(certs) > maxCertificates) {
			t.Fatal("limits")
		}
		if p, err := parseReply(data); err == nil && len(p.sd.Signers) != 1 {
			t.Fatal("signers")
		}
	})
}
