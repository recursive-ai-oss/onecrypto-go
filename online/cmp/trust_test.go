package cmp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/asn1"
	"errors"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/online"
	"recursiveai.org/go/onecrypto/pkix"
)

func parsedName(t *testing.T, s string) pkix.Name {
	n, err := pkix.ParseNameString(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// member is a certificate of ca that may sign, with the extended key usages.
func member(t *testing.T, ca *pkix.Identity, name string, usages ...asn1.ObjectIdentifier) (*pkix.Certificate, *ecdsa.PrivateKey) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	info, err := pkix.NewPublicKeyInfo(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	usage, err := pkix.KeyUsageExtension(1) // digitalSignature
	if err != nil {
		t.Fatal(err)
	}
	extensions := pkix.Extensions{usage}
	if len(usages) > 0 {
		x, err := pkix.ExtendedKeyUsageExtension(usages)
		if err != nil {
			t.Fatal(err)
		}
		extensions = append(extensions, x)
	}
	c, err := pkix.CreateCertificate(&pkix.CertificateTemplate{Subject: parsedName(t, name), PublicKey: info,
		Extensions: extensions, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)},
		ca.Certificate, ca.PrivateKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c, key
}

// signing is a client and a server that answers with signatures of a
// certificate of the trusted CA.
func signing(t *testing.T, shared bool, sender string, usages ...asn1.ObjectIdentifier) (*Client, *server, *pkix.Certificate) {
	ca, err := pkix.CreateCA("CA")
	if err != nil {
		t.Fatal(err)
	}
	s := &server{t: t, sender: parsedName(t, sender)}
	s.signer, s.signerKey = member(t, ca, sender, usages...)
	s.issue = func(key pkix.PublicKeyInfo) []byte {
		c, err := pkix.CreateCertificate(&pkix.CertificateTemplate{Subject: parsedName(t, "CN=device"), PublicKey: key,
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}, ca.Certificate, ca.PrivateKey, nil)
		if err != nil {
			t.Fatal(err)
		}
		return c.Raw
	}
	device, key := member(t, ca, "CN=device")
	c := &Client{URL: "http://ca.test/pkix/", Recipient: parsedName(t, "CN=server"),
		Trusted: []*pkix.Certificate{ca.Certificate},
		Fetcher: online.New(&online.Options{Transport: s, TransportChecksAddresses: true})}
	if shared {
		c.Protection = Protection{Secret: secret, KeyID: []byte("id")}
	} else {
		c.Protection = Protection{Certificate: device, Key: key}
	}
	return c, s, device
}

// both enrolls and revokes, and returns the two errors.
func both(c *Client, held *pkix.Certificate) (enrolled, revoked error) {
	_, _, enrolled = Enroll(context.Background(), c, "CN=device")
	_, revoked = c.Revoke(context.Background(), held, 1)
	return enrolled, revoked
}

func TestRepliesThatMustBeRefused(t *testing.T) {
	for name, x := range map[string]struct {
		shared bool
		sender string
		usages []asn1.ObjectIdentifier
	}{
		"a device signs":                     {false, "CN=server", nil},
		"a device signs, any usage":          {false, "CN=server", []asn1.ObjectIdentifier{oidAnyUsage}},
		"a device signs for a secret":        {true, "CN=server", nil},
		"a signature in place of the secret": {true, "CN=server", []asn1.ObjectIdentifier{oidCMCRA}},
		"another sender":                     {false, "CN=other", []asn1.ObjectIdentifier{oidCMCRA}},
	} {
		c, _, held := signing(t, x.shared, x.sender, x.usages...)
		enrolled, revoked := both(c, held)
		if !errors.Is(enrolled, onecrypto.ErrTampered) || !errors.Is(revoked, onecrypto.ErrTampered) {
			t.Error(name, enrolled, revoked)
		}
	}
}
