package sigstore

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/tsp"
)

// A time-stamping authority whose chain lists its certificate is that
// certificate, not anything else the anchor issued.
func TestListedTimestampCertificate(t *testing.T) {
	now := time.Now()
	issue := func(serial int64, template, parent *x509.Certificate, signer *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template.SerialNumber = big.NewInt(serial)
		template.Subject = pkix.Name{CommonName: "certificate " + big.NewInt(serial).String()}
		template.NotBefore, template.NotAfter = now.Add(-time.Hour), now.Add(time.Hour)
		if parent == nil {
			parent, signer = template, k
		}
		raw, err := x509.CreateCertificate(rand.Reader, template, parent, &k.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(raw)
		if err != nil {
			t.Fatal(err)
		}
		return c, k
	}
	root, rootKey := issue(1, &x509.Certificate{IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}, nil, nil)
	// RFC 3161 2.3: the purpose is critical and alone.
	purpose, err := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}})
	if err != nil {
		t.Fatal(err)
	}
	leaf := func() *x509.Certificate {
		return &x509.Certificate{KeyUsage: x509.KeyUsageDigitalSignature,
			ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Critical: true, Value: purpose}}}
	}
	listed, _ := issue(2, leaf(), root, rootKey)
	other, otherKey := issue(3, leaf(), root, rootKey)

	signature := []byte("the signature")
	digest := sha256.Sum256(signature)
	request, err := tsp.NewRequest(crypto.SHA256, digest[:], nil)
	if err != nil {
		t.Fatal(err)
	}
	authority := &tsp.Authority{Certificate: other, Key: otherKey, TSAPolicy: asn1.ObjectIdentifier{1, 2, 3}}
	response, err := authority.Respond(request.Raw, now)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		chain []*x509.Certificate
		ok    bool
	}{
		"the signer listed":  {[]*x509.Certificate{other, root}, true},
		"only the CA listed": {[]*x509.Certificate{root}, true},
		"another listed":     {[]*x509.Certificate{listed, root}, false},
	} {
		a := Authority{ValidFrom: now.Add(-time.Hour)}
		for _, x := range c.chain {
			a.Certificates = append(a.Certificates, x.Raw)
		}
		_, err := verifyTimestamp(response, &TrustedRoot{TimestampAuthorities: []Authority{a}}, policy.Standard(), signature)
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}
