package scep

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/legacy"
	"recursiveai.org/go/onecrypto/online"
	"recursiveai.org/go/onecrypto/pkix"
)

func caConstraints() pkix.Extension {
	return pkix.Extension{ID: asn1.ObjectIdentifier{2, 5, 29, 19}, Critical: true, Value: []byte{0x30, 3, 1, 1, 0xff}}
}

// make_ issues a certificate for pub, by parent with signer, or self-signed.
func make_(t testing.TB, name string, pub *rsa.PublicKey, parent *pkix.Certificate, signer *rsa.PrivateKey,
	from, to time.Duration, ext ...pkix.Extension) *pkix.Certificate {
	subject, err := pkix.ParseNameString("CN=" + name)
	if err != nil {
		t.Fatal(err)
	}
	info, err := pkix.NewPublicKeyInfo(pub)
	if err != nil {
		t.Fatal(err)
	}
	c, err := pkix.CreateCertificate(&pkix.CertificateTemplate{Subject: subject, PublicKey: info, Extensions: ext,
		NotBefore: time.Now().Add(from), NotAfter: time.Now().Add(to)}, parent, signer, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func extendedUsage(t testing.TB, ids ...asn1.ObjectIdentifier) pkix.Extension {
	x, err := pkix.ExtendedKeyUsageExtension(ids)
	if err != nil {
		t.Fatal(err)
	}
	return x
}

// pki is a CA and another device that it certified.
type pki struct {
	ca, device *pkix.Certificate
}

func newPKI(t testing.TB, ext ...pkix.Extension) pki {
	ca := make_(t, "CA", &keys()[0].PublicKey, nil, keys()[0], -time.Hour, time.Hour, caConstraints())
	usage, err := pkix.KeyUsageExtension(digitalSignature | keyEncipherment)
	if err != nil {
		t.Fatal(err)
	}
	device := make_(t, "another device", &keys()[2].PublicKey, ca, keys()[0], -time.Hour, time.Hour,
		append(pkix.Extensions{usage}, ext...)...)
	return pki{ca, device}
}

func pinnedTo(server *authority) *Client {
	sum := sha256.Sum256(server.ca.Raw)
	return &Client{URL: "http://ca.test/scep", Fingerprint: sum[:], AllowPKCS1v15: true,
		Fetcher: online.New(&online.Options{Transport: server, TransportChecksAddresses: true})}
}

func (p pki) posing(t testing.TB) *authority {
	return &authority{t: t, ca: p.ca, list: []*pkix.Certificate{p.device, p.ca},
		second: p.device, secondKey: keys()[2], secondSigns: true}
}

func TestAnotherDeviceIsNotTheAuthority(t *testing.T) {
	csr, key := request(t)
	for name, ext := range map[string][]pkix.Extension{
		"no extended key usage": nil,
		"client":                {extendedUsage(t, asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 2})},
		"any":                   {extendedUsage(t, asn1.ObjectIdentifier{2, 5, 29, 37, 0})},
	} {
		p := newPKI(t, ext...)
		server := p.posing(t)
		r, err := pinnedTo(server).Enroll(context.Background(), csr, key)
		if r != nil || !errors.Is(err, onecrypto.ErrTampered) {
			t.Fatal(name, r, err)
		}
		if server.readBySecond {
			t.Fatal(name, "the request was encrypted to the other device")
		}
		sum := sha256.Sum256(p.device.Raw)
		for _, want := range []string{"another device", fmt.Sprintf("%x", sum), "RAFingerprints"} {
			if !strings.Contains(err.Error(), want) {
				t.Error(name, "the error does not say", want, err)
			}
		}
	}
}

// Anyone on the path can list a certificate of its own, so the error does not
// suggest pinning one that the pinned CA did not issue.
func TestNoPinSuggestedForAStranger(t *testing.T) {
	csr, key := request(t)
	p := newPKI(t)
	stranger := make_(t, "RA", &keys()[2].PublicKey, nil, keys()[2], -time.Hour, time.Hour)
	server := &authority{t: t, ca: p.ca, list: []*pkix.Certificate{stranger, p.ca},
		second: stranger, secondKey: keys()[2], secondSigns: true}
	_, err := pinnedTo(server).Enroll(context.Background(), csr, key)
	if !errors.Is(err, onecrypto.ErrTampered) || !strings.Contains(err.Error(), "did not issue it") ||
		strings.Contains(err.Error(), "RAFingerprints") {
		t.Fatal(err)
	}
}

func TestPinSetAfterCACertificates(t *testing.T) {
	csr, key := request(t)
	p := newPKI(t)
	rogue := make_(t, "RA", &keys()[2].PublicKey, nil, keys()[2], -time.Hour, time.Hour)
	server := &authority{t: t, ca: p.ca, list: []*pkix.Certificate{rogue, p.ca},
		second: rogue, secondKey: keys()[2], secondSigns: true}
	c := pinnedTo(server)
	pin := c.Fingerprint
	c.Fingerprint, c.TrustFirstAnswer = nil, true
	if _, err := c.CACertificates(context.Background()); err != nil {
		t.Fatal(err)
	}
	c.Fingerprint = pin
	r, err := c.Enroll(context.Background(), csr, key)
	if r != nil || !errors.Is(err, onecrypto.ErrTampered) || server.readBySecond {
		t.Fatal(r, err, server.readBySecond)
	}
}

func TestIssuedUnderAnotherCA(t *testing.T) {
	csr, key := request(t)
	p := newPKI(t)
	evil := make_(t, "CA", &keys()[2].PublicKey, nil, keys()[2], -time.Hour, time.Hour, caConstraints())
	r, err := pinnedTo(&authority{t: t, ca: p.ca, from: evil, fromKey: keys()[2]}).Enroll(context.Background(), csr, key)
	if r != nil || !errors.Is(err, onecrypto.ErrTampered) {
		t.Fatal(r, err)
	}
}

func TestNothingAuthenticatesTheAuthority(t *testing.T) {
	server := &authority{t: t, ca: newPKI(t).ca}
	c := pinnedTo(server)
	c.Fingerprint = nil
	_, _, err := Enroll(context.Background(), c, "CN=device", "challenge")
	if !errors.Is(err, onecrypto.ErrPolicy) || server.sent != 0 {
		t.Fatal(err, server.sent)
	}
	csr, key := request(t)
	if _, err := c.Enroll(context.Background(), csr, key); !errors.Is(err, onecrypto.ErrPolicy) || server.sent != 0 {
		t.Fatal(err, server.sent)
	}
}

func TestValidityOfAuthorityCertificates(t *testing.T) {
	csr, key := request(t)
	for name, window := range map[string][2]time.Duration{
		"expired":       {-2 * time.Hour, -time.Hour},
		"not yet valid": {time.Hour, 2 * time.Hour},
	} {
		ca := make_(t, "CA", &keys()[0].PublicKey, nil, keys()[0], window[0], window[1], caConstraints())
		server := &authority{t: t, ca: ca}
		r, err := pinnedTo(server).Enroll(context.Background(), csr, key)
		if r != nil || !errors.Is(err, onecrypto.ErrTampered) || len(server.types) != 0 {
			t.Fatal(name, r, err, server.types)
		}
		// An expired registration authority does not receive the request.
		p := newPKI(t)
		ra := make_(t, "RA", &keys()[2].PublicKey, p.ca, keys()[0], window[0], window[1],
			extendedUsage(t, asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 28}))
		server = &authority{t: t, ca: p.ca, list: []*pkix.Certificate{ra, p.ca}, second: ra, secondKey: keys()[2]}
		if _, err := pinnedTo(server).Enroll(context.Background(), csr, key); err != nil || server.readBySecond {
			t.Fatal(name, err, server.readBySecond)
		}
	}
}

func TestOversizedRecipientKey(t *testing.T) {
	p := newPKI(t)
	n := new(big.Int).Lsh(big.NewInt(1), maxTestBits)
	n.SetBit(n, 0, 1)
	usage, err := pkix.KeyUsageExtension(keyEncipherment)
	if err != nil {
		t.Fatal(err)
	}
	big_ := make_(t, "big", &rsa.PublicKey{N: n, E: 65537}, p.ca, keys()[0], -time.Hour, time.Hour, usage)
	to, _, err := recipient([]*pkix.Certificate{big_, p.ca})
	if err != nil || to != p.ca {
		t.Fatal("an oversized key was chosen", err)
	}
}

const maxTestBits = 16500

// rc2Envelope is EnvelopedData with RC2-CBC content, 128 effective bits.
func rc2Envelope(t testing.TB, data []byte, to *pkix.Certificate, toKey *rsa.PublicKey) []byte {
	secret := make([]byte, 24)
	rand.Read(secret)
	key, iv := secret[:16], secret[16:]
	encrypted, err := rsa.EncryptPKCS1v15(rand.Reader, toKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pad := 8 - len(data)%8
	plain := append([]byte(nil), data...)
	for range pad {
		plain = append(plain, byte(pad))
	}
	block, err := legacy.NewRC2(key, 128)
	if err != nil {
		t.Fatal(err)
	}
	// The type only decrypts, so CBC is built from the last block backwards:
	// choose a ciphertext block, and what precedes it follows from the
	// plaintext it must give.
	padded := make([]byte, len(plain))
	next := make([]byte, 8)
	rand.Read(next)
	for at := len(plain) - 8; at >= 0; at -= 8 {
		copy(padded[at:], next)
		block.Decrypt(next, padded[at:at+8])
		for i := range next {
			next[i] ^= plain[at+i]
		}
	}
	copy(iv, next)
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.OID(cms.OIDEnvelopedData)
		b.Explicit(0, func(b *der.Builder) {
			b.Sequence(func(b *der.Builder) {
				b.Int64(0)
				b.Set(func(b *der.Builder) {
					b.Sequence(func(b *der.Builder) {
						b.Int64(0)
						b.Sequence(func(b *der.Builder) {
							b.Raw(to.Issuer.Raw)
							b.BigInt(to.SerialNumber)
						})
						b.Sequence(func(b *der.Builder) {
							b.OID(oidRSA)
							b.Null()
						})
						b.OctetString(encrypted)
					})
				})
				b.Sequence(func(b *der.Builder) {
					b.OID(cms.OIDData)
					b.Sequence(func(b *der.Builder) {
						b.OID(asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 2})
						b.Sequence(func(b *der.Builder) {
							b.Int64(58)
							b.OctetString(iv)
						})
					})
					b.Primitive(der.ClassContext, 0, padded)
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

func TestTripleDESDoesNotAllowRC2(t *testing.T) {
	csr, key := request(t)
	server := &authority{t: t, ca: newPKI(t).ca}
	server.cipher = func(data []byte, to *pkix.Certificate, k *rsa.PublicKey) []byte { return rc2Envelope(t, data, to, k) }
	c := pinnedTo(server)
	c.AllowTripleDES = true
	if r, err := c.Enroll(context.Background(), csr, key); r != nil || !errors.Is(err, onecrypto.ErrPolicy) {
		t.Fatal(r, err)
	}
}
