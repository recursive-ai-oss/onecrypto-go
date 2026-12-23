package cmp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/asn1"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/online"
	"recursiveai.org/go/onecrypto/pkix"
)

var secret = []byte("shared secret for tests")

// fault spoils one thing of the replies.
type fault struct {
	flip, strip, transaction, nonce, otherKey bool
	// onlyConfirm applies the fault to pkiconf alone.
	onlyConfirm bool
	waiting     bool
}

type server struct {
	t     *testing.T
	fault fault
	issue func(key pkix.PublicKeyInfo) []byte
	sent  []int
	cert  []byte
	// signer and signerKey, when set, protect the replies with a signature in
	// place of the shared secret.
	signer    *pkix.Certificate
	signerKey crypto.Signer
	// sender names the server in the header. The zero value is the empty name.
	sender pkix.Name
}

func build(t *testing.T, f func(*der.Builder)) []byte {
	var b der.Builder
	f(&b)
	out, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (s *server) RoundTrip(r *http.Request) (*http.Response, error) {
	data, _ := io.ReadAll(r.Body)
	m, err := Parse(data)
	if err != nil {
		s.t.Fatal(err)
	}
	s.sent = append(s.sent, m.BodyType)
	f := s.fault
	if f.onlyConfirm && m.BodyType != BodyCertConf {
		f = fault{}
	}
	var bodyType int
	var body []byte
	switch m.BodyType {
	case BodyIR:
		certificate := s.certificate(m.Body)
		if f.otherKey {
			other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			info, err := pkix.NewPublicKeyInfo(other.Public())
			if err != nil {
				s.t.Fatal(err)
			}
			certificate = s.issue(info)
		}
		s.cert = certificate
		bodyType = BodyIP
		body = s.response(0, certificate)
		if f.waiting {
			body = s.response(3, nil)
		}
	case BodyPollReq:
		if s.fault.waiting && len(s.sent) < 3 {
			bodyType = BodyPollRep
			body = build(s.t, func(b *der.Builder) {
				b.Sequence(func(b *der.Builder) {
					b.Sequence(func(b *der.Builder) { b.Int64(0); b.Int64(0) })
				})
			})
		} else {
			bodyType, body = BodyIP, s.response(0, s.cert)
		}
	case BodyCertConf:
		bodyType, body = BodyPKIConf, []byte{5, 0}
	case BodyRR:
		bodyType, body = BodyRP, build(s.t, func(b *der.Builder) {
			b.Sequence(func(b *der.Builder) {
				b.Sequence(func(b *der.Builder) { b.Sequence(func(b *der.Builder) { b.Int64(0) }) })
			})
		})
	}
	alg, err := macParameters(&Protection{})
	if err != nil {
		s.t.Fatal(err)
	}
	transaction, nonce := m.TransactionID, m.SenderNonce
	if f.transaction {
		transaction = []byte("another")
	}
	if f.nonce {
		nonce = []byte("another")
	}
	if s.signer != nil {
		if alg, _, err = sign(s.signerKey, []byte{0x30, 0}); err != nil {
			s.t.Fatal(err)
		}
	}
	sender := s.sender.Raw
	if sender == nil {
		sender = []byte{0x30, 0}
	}
	header := build(s.t, func(b *der.Builder) {
		b.Sequence(func(b *der.Builder) {
			b.Int64(2)
			b.Explicit(4, func(b *der.Builder) { b.Raw(sender) })
			b.Explicit(4, func(b *der.Builder) { b.Raw([]byte{0x30, 0}) })
			b.Explicit(1, func(b *der.Builder) { writeAlgorithm(b, alg) })
			b.Explicit(4, func(b *der.Builder) { b.OctetString(transaction) })
			b.Explicit(5, func(b *der.Builder) { b.OctetString([]byte("server nonce")) })
			b.Explicit(6, func(b *der.Builder) { b.OctetString(nonce) })
		})
	})
	wrapped := build(s.t, func(b *der.Builder) {
		b.Explicit(uint32(bodyType), func(b *der.Builder) { b.Raw(body) })
	})
	part, err := protected(header, wrapped)
	if err != nil {
		s.t.Fatal(err)
	}
	var protection []byte
	if s.signer != nil {
		_, protection, err = sign(s.signerKey, part)
	} else {
		protection, err = mac(alg, secret, part, false)
	}
	if err != nil {
		s.t.Fatal(err)
	}
	if f.flip {
		protection[0] ^= 1
	}
	reply := build(s.t, func(b *der.Builder) {
		b.Sequence(func(b *der.Builder) {
			b.Raw(header)
			b.Raw(wrapped)
			if !f.strip {
				b.Explicit(0, func(b *der.Builder) { b.BitString(protection) })
			}
			if s.signer != nil {
				b.Explicit(1, func(b *der.Builder) { b.Sequence(func(b *der.Builder) { b.Raw(s.signer.Raw) }) })
			}
		})
	})
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(reply)),
		ContentLength: int64(len(reply)), Request: r}, nil
}

// certificate issues for the key in the request's template.
func (s *server) certificate(requests []byte) []byte {
	e, err := der.Options{}.Decode(requests)
	if err != nil {
		s.t.Fatal(err)
	}
	list, _ := e.Children()
	message, _ := list[0].Children()
	request, _ := message[0].Children()
	template, _ := request[1].Children()
	for _, field := range template {
		if field.IsContext(6) {
			spki := build(s.t, func(b *der.Builder) {
				b.Sequence(func(b *der.Builder) { b.Raw(field.Content) })
			})
			info, err := pkix.ParsePublicKeyInfo(spki)
			if err != nil {
				s.t.Fatal(err)
			}
			return s.issue(info)
		}
	}
	s.t.Fatal("no key in the template")
	return nil
}

func (s *server) response(status int64, certificate []byte) []byte {
	return build(s.t, func(b *der.Builder) {
		b.Sequence(func(b *der.Builder) {
			b.Sequence(func(b *der.Builder) {
				b.Sequence(func(b *der.Builder) {
					b.Int64(0)
					b.Sequence(func(b *der.Builder) { b.Int64(status) })
					if certificate != nil {
						b.Sequence(func(b *der.Builder) {
							b.Explicit(0, func(b *der.Builder) { b.Raw(certificate) })
						})
					}
				})
			})
		})
	})
}

func enrol(t *testing.T, f fault) (*server, *pkix.Certificate, crypto.Signer, error) {
	s, c := mock(t, f)
	r, err := Enroll(context.Background(), c, "CN=device")
	if err != nil {
		return s, nil, nil, err
	}
	return s, r.Certificate, r.Key, nil
}

func mock(t *testing.T, f fault) (*server, *Client) {
	ca, err := pkix.NewCA("CA")
	if err != nil {
		t.Fatal(err)
	}
	s := &server{t: t, fault: f}
	s.issue = func(key pkix.PublicKeyInfo) []byte {
		name, err := pkix.ParseNameString("CN=device,O=Added")
		if err != nil {
			t.Fatal(err)
		}
		c, err := pkix.CreateCertificate(&pkix.CertificateTemplate{Subject: name, PublicKey: key,
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}, ca.Certificate, ca.PrivateKey, nil)
		if err != nil {
			t.Fatal(err)
		}
		return c.Raw
	}
	c := &Client{URL: "http://ca.test/pkix/", Protection: Protection{Secret: secret, KeyID: []byte("id")},
		Fetcher: online.New(&online.Options{Transport: s, TransportChecksAddresses: true})}
	return s, c
}

// A request the server has not decided is an error that can be taken up again,
// never a response without a certificate.
func TestPending(t *testing.T) {
	s, c := mock(t, fault{waiting: true})
	c.MaxPollWait = time.Nanosecond
	r, err := Enroll(context.Background(), c, "CN=device")
	var pending *PendingError
	if r != nil || !errors.As(err, &pending) || pending.Transaction == nil || pending.Key == nil {
		t.Fatal(r, err)
	}
	c.MaxPollWait = 0
	got, err := c.Poll(context.Background(), pending.Transaction)
	if err != nil || got.Certificate == nil || !got.Confirmed || s.sent[len(s.sent)-1] != BodyCertConf {
		t.Fatal(got, err, s.sent)
	}
}

func TestEnroll(t *testing.T) {
	for _, waiting := range []bool{false, true} {
		s, cert, key, err := enrol(t, fault{waiting: waiting})
		if err != nil {
			t.Fatal(err)
		}
		if cert == nil || key == nil || s.sent[len(s.sent)-1] != BodyCertConf {
			t.Fatal("unexpected exchange", s.sent)
		}
	}
}

func TestReplyRefusals(t *testing.T) {
	for name, f := range map[string]fault{
		"protection":               {flip: true},
		"unprotected":              {strip: true},
		"transaction":              {transaction: true},
		"nonce":                    {nonce: true},
		"another key":              {otherKey: true},
		"confirmation protection":  {flip: true, onlyConfirm: true},
		"confirmation unprotected": {strip: true, onlyConfirm: true},
		"confirmation transaction": {transaction: true, onlyConfirm: true},
		"confirmation nonce":       {nonce: true, onlyConfirm: true},
	} {
		_, cert, _, err := enrol(t, f)
		if cert != nil || !errors.Is(err, onecrypto.ErrTampered) {
			t.Errorf("%s: got %v", name, err)
		}
		if err != nil && strings.Contains(err.Error(), string(secret)) {
			t.Errorf("%s: the secret is in the error", name)
		}
	}
}

func TestIterationBound(t *testing.T) {
	alg, err := macParameters(&Protection{Iterations: maxIterations})
	if err != nil {
		t.Fatal(err)
	}
	// A larger count than allowed, as a server might send.
	alg.Parameters = bytes.Replace(alg.Parameters, []byte{2, 3, 0x0f, 0x42, 0x40}, []byte{2, 3, 0x7f, 0xff, 0xff}, 1)
	if _, err := mac(alg, secret, nil, false); !errors.Is(err, onecrypto.ErrLimit) {
		t.Fatal(err)
	}
}

func TestSignedReplies(t *testing.T) {
	ca, err := pkix.NewCA("CA")
	if err != nil {
		t.Fatal(err)
	}
	stranger, err := pkix.NewCA("Stranger")
	if err != nil {
		t.Fatal(err)
	}
	header, body := []byte{0x30, 0}, []byte{0xb3, 2, 5, 0}
	part, err := protected(header, body)
	if err != nil {
		t.Fatal(err)
	}
	alg, sig, err := sign(stranger.PrivateKey, part)
	if err != nil {
		t.Fatal(err)
	}
	m := &Message{ProtectionAlgorithm: &alg, Protection: sig, header: header, body: body,
		ExtraCertificates: []*pkix.Certificate{stranger.Certificate}}
	c := &Client{Trusted: []*pkix.Certificate{ca.Certificate}}
	if err := c.verify(m); !errors.Is(err, onecrypto.ErrTampered) {
		t.Fatal("a stranger was accepted:", err)
	}
	c.Trusted = []*pkix.Certificate{stranger.Certificate}
	// A CA certificate without the digital signature usage may not sign replies.
	if err := c.verify(m); !errors.Is(err, onecrypto.ErrTampered) {
		t.Fatal("a certificate that may not sign was accepted:", err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	info, err := pkix.NewPublicKeyInfo(leafKey.Public())
	if err != nil {
		t.Fatal(err)
	}
	name_, err := pkix.ParseNameString("CN=server")
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := pkix.CreateCertificate(&pkix.CertificateTemplate{Subject: name_, PublicKey: info,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}, ca.Certificate, ca.PrivateKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	if m.Protection, err = func() ([]byte, error) { _, s, err := sign(leafKey, part); return s, err }(); err != nil {
		t.Fatal(err)
	}
	if *m.ProtectionAlgorithm, _, err = sign(leafKey, part); err != nil {
		t.Fatal(err)
	}
	m.ExtraCertificates = []*pkix.Certificate{leaf}
	c.Trusted = []*pkix.Certificate{ca.Certificate}
	if err := c.verify(m); !errors.Is(err, onecrypto.ErrTampered) {
		t.Fatal("a certificate without a role signed a reply:", err)
	}
	for name, c2 := range map[string]struct {
		usage    asn1.ObjectIdentifier
		accepted bool
	}{
		"cmcCA": {oidCMCCA, true},
		"cmcRA": {oidCMCRA, true},
		"any":   {oidAnyUsage, false},
		"TLS":   {asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1}, false},
	} {
		usage, err := pkix.ExtendedKeyUsageExtension([]asn1.ObjectIdentifier{c2.usage})
		if err != nil {
			t.Fatal(err)
		}
		other, err := pkix.CreateCertificate(&pkix.CertificateTemplate{Subject: name_, PublicKey: info,
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			Extensions: pkix.Extensions{usage}}, ca.Certificate, ca.PrivateKey, nil)
		if err != nil {
			t.Fatal(err)
		}
		m.ExtraCertificates = []*pkix.Certificate{other}
		err = c.verify(m)
		if c2.accepted && err != nil || !c2.accepted && !errors.Is(err, onecrypto.ErrTampered) {
			t.Fatal(name, err)
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range [][]byte{
		{0x30, 0x1b, 0x30, 0x0b, 2, 1, 2, 0xa4, 2, 0x30, 0, 0xa4, 2, 0x30, 0, 0xb3, 2, 5, 0},
		{0x30, 0x80, 0x30, 0x80},
		{0x30, 0x84, 0x7f, 0xff, 0xff, 0xff, 0},
		{0x30, 3, 2, 1, 0},
		nil,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if m, err := Parse(data); err == nil {
			if len(m.ExtraCertificates) > maxCertificates || m.Version < 1 {
				t.Fatal("limits")
			}
		}
		certRep(data)
		pollRep(data)
		revRep(data)
		errorBody(data)
	})
}
