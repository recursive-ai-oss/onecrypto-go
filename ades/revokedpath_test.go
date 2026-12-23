package ades_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/xmldsig"
)

// A path that cannot read the list must not hide what another shows.
func TestRevokedOnAnotherPath(t *testing.T) {
	roots, intermediates, leaf, key, crls := twoRoots(t)
	p := newPKI(t)
	p.signer = xmldsig.Signer{Key: key, Certificate: certificate(t, leaf)}
	doc := p.sign(t, invoice, nil)
	// A list issued before the signing time would not be fresh.
	time.Sleep(1100 * time.Millisecond)
	s, err := one(t, doc, &ades.VerifyOptions{PKIXRoots: roots, PKIXCertificates: intermediates, CRLs: crls, AllowUnknownRevocation: true})
	if err == nil || s.Revocation != ades.RevocationRevoked || s.SubIndication != ades.RevokedNoProof {
		t.Error(s.Chain, s.Revocation, s.SubIndication, err)
	}
}

// twoRoots is a signer under an authority certified by two roots, whose list
// signer only the second one certified: only the path to that root shows the
// list, which revokes the signer.
func twoRoots(t *testing.T, leafExtensions ...pkix.Extension) (roots, intermediates []*pkix.Certificate, leaf *pkix.Certificate, key crypto.Signer, crls []*pkix.CRL) {
	t.Helper()
	newKey := func() crypto.Signer {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	make := func(name string, k crypto.Signer, by *pkix.Certificate, byKey crypto.Signer, ca bool, extensions ...pkix.Extension) *pkix.Certificate {
		subject, err := pkix.ParseNameString("CN=" + name)
		if err != nil {
			t.Fatal(err)
		}
		public, err := pkix.NewPublicKeyInfo(k.Public())
		if err != nil {
			t.Fatal(err)
		}
		constraints, err := pkix.BasicConstraints{CA: ca}.Extension()
		if err != nil {
			t.Fatal(err)
		}
		c, err := pkix.CreateCertificate(&pkix.CertificateTemplate{
			Subject: subject, PublicKey: public,
			NotBefore: time.Now().AddDate(0, -1, 0), NotAfter: time.Now().AddDate(0, 1, 0),
			Extensions: append(pkix.Extensions{constraints}, extensions...),
		}, by, byKey, nil)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	usage := func(u x509.KeyUsage) pkix.Extension {
		x, err := pkix.KeyUsageExtension(u)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	authority := usage(x509.KeyUsageCertSign | x509.KeyUsageCRLSign)
	rootKey, otherKey, caKey, listKey := newKey(), newKey(), newKey(), newKey()
	root := make("Root", rootKey, nil, rootKey, true, authority)
	other := make("Root 2", otherKey, nil, otherKey, true, authority)
	first := make("CA", caKey, root, rootKey, true, authority)
	second := make("CA", caKey, other, otherKey, true, usage(x509.KeyUsageCertSign))
	lists := make("CA", listKey, other, otherKey, false, usage(x509.KeyUsageCRLSign))
	key = newKey()
	leaf = make("signer", key, first, caKey, false, append(leafExtensions, usage(x509.KeyUsageDigitalSignature))...)
	crl, err := pkix.CreateCRL(&pkix.CRLTemplate{
		ThisUpdate: time.Now().Add(-time.Second), NextUpdate: time.Now().Add(time.Hour), Number: big.NewInt(1),
		Entries: []pkix.RevocationEntry{{SerialNumber: leaf.SerialNumber, RevocationDate: time.Now().Add(-time.Minute)}},
	}, lists, listKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The list signer's own status, which these rules ask for too.
	clean, err := pkix.CreateCRL(&pkix.CRLTemplate{
		ThisUpdate: time.Now().Add(-time.Second), NextUpdate: time.Now().Add(time.Hour), Number: big.NewInt(1),
	}, other, otherKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	return []*pkix.Certificate{root, other}, []*pkix.Certificate{first, second, lists}, leaf, key, []*pkix.CRL{crl, clean}
}
