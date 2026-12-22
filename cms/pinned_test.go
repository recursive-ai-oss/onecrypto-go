package cms_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
	"recursiveai.org/go/onecrypto/policy"
)

// A certificate the sender adds under the authority's name does not let a
// revocation of a pinned signer be dropped.
func TestPinnedSignerBesideMadeUpIssuer(t *testing.T) {
	now := time.Now()
	issue := func(cn string, serial int64, key pkix.PublicKeyInfo, use x509.KeyUsage, by *pkix.Certificate, signer crypto.Signer) *pkix.Certificate {
		name, err := pkix.ParseNameString("CN=" + cn)
		if err != nil {
			t.Fatal(err)
		}
		usage, err := pkix.KeyUsageExtension(use)
		if err != nil {
			t.Fatal(err)
		}
		c, err := pkix.CreateCertificate(&pkix.CertificateTemplate{Subject: name, PublicKey: key, SerialNumber: big.NewInt(serial),
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), Extensions: pkix.Extensions{usage}}, by, signer, nil)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	newKey := func() (*ecdsa.PrivateKey, pkix.PublicKeyInfo) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		info, err := pkix.NewPublicKeyInfo(k.Public())
		if err != nil {
			t.Fatal(err)
		}
		return k, info
	}
	caKey, caInfo := newKey()
	all := x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	ca := issue("Authority", 1, caInfo, all, nil, caKey)
	leafKey, leafInfo := newKey()
	leaf := issue("Signer", 2, leafInfo, x509.KeyUsageDigitalSignature, ca, caKey)

	unknown, err := asn1.Marshal(struct {
		Algorithm struct{ ID asn1.ObjectIdentifier }
		Key       asn1.BitString
	}{struct{ ID asn1.ObjectIdentifier }{asn1.ObjectIdentifier{1, 3, 9999, 1}}, asn1.BitString{Bytes: []byte{1}, BitLength: 8}})
	if err != nil {
		t.Fatal(err)
	}
	junkKey, err := pkix.ParsePublicKeyInfo(unknown)
	if err != nil {
		t.Fatal(err)
	}
	strangerKey, strangerInfo := newKey()
	junk, err := issue("Authority", 3, junkKey, x509.KeyUsageDigitalSignature, issue("Stranger", 4, strangerInfo, all, nil, strangerKey), strangerKey).X509()
	if err != nil {
		t.Fatal(err)
	}
	revocation, err := pkix.CreateCRL(&pkix.CRLTemplate{ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour), Number: big.NewInt(1),
		Entries: []pkix.RevocationEntry{{SerialNumber: leaf.SerialNumber, RevocationDate: now.Add(-time.Minute)}}}, ca, caKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	sent, err := cms.SignBytes([]byte("a letter"), []cms.Signer{{PKIXCertificate: leaf, Key: leafKey}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	added, err := cms.Augment(sent, cms.Additions{Certificates: []*x509.Certificate{junk}}, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	for name, msg := range map[string][]byte{"as sent": sent, "added to": added} {
		o := &cms.VerifyOptions{PKIXRoots: []*pkix.Certificate{leaf}, Revocation: validate.RequireAll}
		if _, _, err := cms.VerifyBytes(msg, o); err != nil {
			t.Error(name, "without revocation data:", err)
		}
		o.CRLs = []*pkix.CRL{revocation}
		if _, _, err := cms.VerifyBytes(msg, o); err == nil {
			t.Error(name, "revoked signer accepted")
		}
	}
}
