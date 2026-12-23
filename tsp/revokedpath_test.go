package tsp_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
	"recursiveai.org/go/onecrypto/tsp"
)

// A path that cannot read the list must not hide what another shows.
func TestRevokedOnAnotherPath(t *testing.T) {
	eku, err := pkix.ExtendedKeyUsageExtension([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}})
	if err != nil {
		t.Fatal(err)
	}
	eku.Critical = true
	roots, intermediates, leaf, key, crl := twoRoots(t, eku)
	x, err := leaf.X509()
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("data"))
	q, err := tsp.NewRequest(crypto.SHA256, digest[:], nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := (&tsp.Authority{Certificate: x, Key: key, TSAPolicy: policyID}).Respond(q.Raw, time.Now().AddDate(0, 0, -1))
	if err != nil {
		t.Fatal(err)
	}
	r, err := tsp.Verify(response, q, &tsp.VerifyOptions{Validate: validate.Options{
		Anchors: validate.Anchors(roots...), Intermediates: intermediates, CRLs: []*pkix.CRL{crl}, AllowUnknownRevocation: true,
	}})
	if err == nil || r.Trust != tsp.Untrusted || r.Path == nil || r.Path.Revocation != validate.RevocationRevoked {
		t.Error(r.Trust, err)
	}
}

// twoRoots is a signer under an authority certified by two roots, whose list
// signer only the second one certified: only the path to that root shows the
// list, which revokes the signer.
func twoRoots(t *testing.T, leafExtensions ...pkix.Extension) (roots, intermediates []*pkix.Certificate, leaf *pkix.Certificate, key crypto.Signer, crl *pkix.CRL) {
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
	return []*pkix.Certificate{root, other}, []*pkix.Certificate{first, second, lists}, leaf, key, crl
}
