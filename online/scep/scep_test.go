package scep

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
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
	signer, transaction, nonce, otherKey, otherRecipient, noNonce, sha1 bool
	status                                                              string
}

type authority struct {
	t     testing.TB
	ca    *pkix.Certificate
	fault fault
	// list, when set, is what GetCACert answers, in place of ca alone.
	list []*pkix.Certificate
	// second is a further certificate with its key. It can read what is
	// encrypted to it, and signs the replies when secondSigns.
	second      *pkix.Certificate
	secondKey   *rsa.PrivateKey
	secondSigns bool
	// from, when set, issues in place of ca.
	from    *pkix.Certificate
	fromKey *rsa.PrivateKey
	// cipher, when set, encrypts the reply in place of the default.
	cipher func(content []byte, to *pkix.Certificate, key *rsa.PublicKey) []byte
	// readBySecond is set when a request was encrypted to second.
	readBySecond bool
	// sent counts the requests received, types the pkiMessages among them.
	sent  int
	types []string
}

func (a *authority) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	a.sent++
	switch r.URL.Query().Get("operation") {
	case "GetCACaps":
		body = []byte("POSTPKIOperation\nSHA-256\nAES\n")
	case "GetCACert":
		body = a.ca.Raw
		if a.list != nil {
			var certs []*x509.Certificate
			for _, c := range a.list {
				x, err := x509.ParseCertificate(c.Raw)
				if err != nil {
					a.t.Fatal(err)
				}
				certs = append(certs, x)
			}
			var err error
			if body, err = cms.CertificatesOnly(certs, nil); err != nil {
				a.t.Fatal(err)
			}
		}
	case "PKIOperation":
		data, _ := io.ReadAll(r.Body)
		body = a.reply(data)
	}
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)), Request: r}, nil
}

func (a *authority) reply(message []byte) []byte {
	t := a.t
	sd, err := cms.ParseSignedData(message, limits())
	if err != nil {
		t.Fatal(err)
	}
	s := sd.Signers[0]
	transaction, _ := single(s, oidTransactionID, der.TagPrintableString)
	nonce, _ := single(s, oidSenderNonce, der.TagOctetString)
	messageType, _ := single(s, oidMessageType, der.TagPrintableString)
	a.types = append(a.types, messageType)
	csrDER, _, err := cms.DecryptBytes(sd.Content, []cms.RecipientKey{{PKIXCertificate: a.ca, Key: keys()[0]}}, &cms.DecryptOptions{AllowUnauthenticated: true})
	if err != nil && a.second != nil {
		csrDER, _, err = cms.DecryptBytes(sd.Content, []cms.RecipientKey{{PKIXCertificate: a.second, Key: a.secondKey}}, &cms.DecryptOptions{AllowUnauthenticated: true})
		a.readBySecond = a.readBySecond || err == nil
	}
	if err != nil {
		t.Fatal(err)
	}
	// Polls and retrievals name what they want and carry no request: they are
	// answered for the device of the tests.
	if messageType != pkcsReq && messageType != renewalReq {
		csrDER, _ = request(t)
	}
	csr, err := pkix.ParseRequest(csrDER, nil)
	if err != nil {
		t.Fatal(err)
	}
	info := csr.PublicKey
	if a.fault.otherKey {
		if info, err = pkix.NewPublicKeyInfo(keys()[2].Public()); err != nil {
			t.Fatal(err)
		}
	}
	parent, parentKey := a.ca, keys()[0]
	if a.from != nil {
		parent, parentKey = a.from, a.fromKey
	}
	issued, err := pkix.CreateCertificate(&pkix.CertificateTemplate{Subject: csr.Subject, PublicKey: info,
		SerialNumber: big.NewInt(7),
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}, parent, parentKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	issuedX509, err := x509.ParseCertificate(issued.Raw)
	if err != nil {
		t.Fatal(err)
	}
	var crls [][]byte
	if messageType == getCRL {
		crls = [][]byte{{0x30, 0x00}}
	}
	certs, err := cms.CertificatesOnly([]*x509.Certificate{issuedX509}, crls)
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
	if a.cipher != nil {
		content = a.cipher(certs, to, toKey.(*rsa.PublicKey))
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
	if a.secondSigns {
		signer, key = a.second, a.secondKey
	}
	if a.fault.sha1 {
		return signSHA1(t, content, signer, key, attributes)
	}
	out, err := cms.SignBytes(content, []cms.Signer{{PKIXCertificate: signer, Key: key, Hash: crypto.SHA256,
		SignedAttributes: attributes}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// signSHA1 builds the SignedData by hand, since the library does not write
// SHA-1.
func signSHA1(t testing.TB, content []byte, signer *pkix.Certificate, key *rsa.PrivateKey, attributes []cms.Attribute) []byte {
	oidSHA1 := asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	digest := sha1.Sum(content)
	contentType, err := attribute(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}, func(b *der.Builder) { b.OID(cms.OIDData) })
	if err != nil {
		t.Fatal(err)
	}
	messageDigest, err := attribute(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}, func(b *der.Builder) { b.OctetString(digest[:]) })
	if err != nil {
		t.Fatal(err)
	}
	var set der.Builder
	set.Set(func(b *der.Builder) {
		for _, x := range append(attributes, contentType, messageDigest) {
			b.Sequence(func(b *der.Builder) {
				b.OID(x.Type)
				b.Set(func(b *der.Builder) { b.Raw(x.Values[0]) })
			})
		}
	})
	signed, err := set.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	sum := sha1.Sum(signed)
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA1, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	implicit := bytes.Clone(signed)
	implicit[0] = 0xa0 // [0] IMPLICIT in SignerInfo (RFC 5652 5.3).
	algorithm := func(b *der.Builder, id asn1.ObjectIdentifier) {
		b.Sequence(func(b *der.Builder) {
			b.OID(id)
			b.Null()
		})
	}
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.OID(cms.OIDSignedData)
		b.Explicit(0, func(b *der.Builder) {
			b.Sequence(func(b *der.Builder) {
				b.Int64(1)
				b.Set(func(b *der.Builder) { algorithm(b, oidSHA1) })
				b.Sequence(func(b *der.Builder) {
					b.OID(cms.OIDData)
					b.Explicit(0, func(b *der.Builder) { b.OctetString(content) })
				})
				b.Constructed(der.ClassContext, 0, func(b *der.Builder) { b.Raw(signer.Raw) })
				b.Set(func(b *der.Builder) {
					b.Sequence(func(b *der.Builder) {
						b.Int64(1)
						b.Sequence(func(b *der.Builder) {
							b.Raw(signer.Issuer.Raw)
							b.BigInt(signer.SerialNumber)
						})
						algorithm(b, oidSHA1)
						b.Raw(implicit)
						algorithm(b, oidRSA)
						b.OctetString(signature)
					})
				})
			})
		})
	})
	out, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func client(t testing.TB, f fault) *Client {
	a := &authority{t: t, ca: certificate(t, "CA", keys()[0]), fault: f}
	sum := sha256.Sum256(a.ca.Raw)
	return &Client{URL: "http://ca.test/scep", Fingerprint: sum[:], AllowPKCS1v15: true,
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
	if r.Certificate == nil {
		t.Fatal("no certificate")
	}
	// A nil error always means a certificate: refusal and pending are errors.
	r, err = client(t, fault{status: "2"}).Enroll(context.Background(), csr, key)
	var refused *StatusError
	if r != nil || !errors.As(err, &refused) || refused.FailInfo != "bad-request" || !errors.Is(err, online.ErrRejected) {
		t.Fatal(r, err)
	}
	r, err = client(t, fault{status: "3"}).Enroll(context.Background(), csr, key)
	var pending *PendingError
	if r != nil || !errors.As(err, &pending) || pending.Transaction == nil || pending.Key != nil {
		t.Fatal(r, err)
	}
	for _, shown := range []string{fmt.Sprintf("%v %+v %#v %s", err, pending, pending, pending.Transaction), fmt.Sprintf("%#v", *pending)} {
		if strings.Contains(shown, "0x") || len(shown) > 200 {
			t.Fatal("the error prints its transaction")
		}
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

func TestSHA1Reply(t *testing.T) {
	csr, key := request(t)
	c := client(t, fault{sha1: true})
	if r, err := c.Enroll(context.Background(), csr, key); r != nil || !errors.Is(err, onecrypto.ErrPolicy) {
		t.Fatal(r, err)
	}
	c.AllowSHA1 = true
	if r, err := c.Enroll(context.Background(), csr, key); err != nil || r.Certificate == nil {
		t.Fatal(r, err)
	}
}

func TestLaterRequests(t *testing.T) {
	ctx := context.Background()
	csr, key := request(t)
	current, serial := certificate(t, "device", key), big.NewInt(7)
	c := client(t, fault{status: "3"})
	_, err := c.Enroll(ctx, csr, key)
	var pending *PendingError
	if !errors.As(err, &pending) {
		t.Fatal(err)
	}
	if _, again := c.Poll(ctx, pending.Transaction); !errors.As(again, new(*PendingError)) {
		t.Fatal(again)
	}
	c = client(t, fault{})
	for name, send := range map[string]func() (*Response, error){
		"renew": func() (*Response, error) { return c.Renew(ctx, csr, current, key) },
		"poll":  func() (*Response, error) { return c.Poll(ctx, pending.Transaction) },
		"cert":  func() (*Response, error) { return c.GetCertificate(ctx, serial, current, key) },
	} {
		r, err := send()
		if err != nil || r.Certificate == nil || r.Certificate.SerialNumber.Cmp(serial) != 0 {
			t.Fatal(name, r, err)
		}
	}
	if r, err := c.GetCRL(ctx, serial, current, key); err != nil || len(r.CRL) == 0 {
		t.Fatal(r, err)
	}
	if _, err := c.GetCertificate(ctx, big.NewInt(8), current, key); !errors.Is(err, onecrypto.ErrTampered) {
		t.Fatal(err)
	}
}

func TestKeyTransportNotAsked(t *testing.T) {
	ctx := context.Background()
	csr, key := request(t)
	current := certificate(t, "device", key)
	_, err := client(t, fault{status: "3"}).Enroll(ctx, csr, key)
	var pending *PendingError
	if !errors.As(err, &pending) {
		t.Fatal(err)
	}
	server := &authority{t: t, ca: certificate(t, "CA", keys()[0])}
	c := &Client{URL: "http://ca.test/scep",
		Fetcher: online.New(&online.Options{Transport: server, TransportChecksAddresses: true})}
	for name, send := range map[string]func() error{
		"enroll":   func() error { _, err := c.Enroll(ctx, csr, key); return err },
		"one call": func() error { _, err := Enroll(ctx, c, "CN=device", ""); return err },
		"renew":    func() error { _, err := c.Renew(ctx, csr, current, key); return err },
		"poll":     func() error { _, err := c.Poll(ctx, pending.Transaction); return err },
		"cert":     func() error { _, err := c.GetCertificate(ctx, big.NewInt(7), current, key); return err },
		"crl":      func() error { _, err := c.GetCRL(ctx, big.NewInt(7), current, key); return err },
	} {
		if err := send(); !errors.Is(err, onecrypto.ErrPolicy) || !strings.Contains(err.Error(), "AllowPKCS1v15") {
			t.Error(name, err)
		}
	}
	if server.sent != 0 {
		t.Fatal("something was sent:", server.sent)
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
