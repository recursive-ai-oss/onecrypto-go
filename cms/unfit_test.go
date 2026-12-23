package cms_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"strings"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
)

type issued struct {
	c *pkix.Certificate
	k crypto.Signer
}

var issuedSerial int64

// issueCert makes a certificate under parent, self-signed when parent is nil.
func issueCert(t *testing.T, parent *issued, ca bool, usage x509.KeyUsage, to time.Duration, more ...pkix.Extension) issued {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuedSerial++
	name := "CN=signer"
	if ca {
		name = "CN=ca " + big.NewInt(issuedSerial).String()
	}
	subject, err := pkix.ParseNameString(name)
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
	ku, err := pkix.KeyUsageExtension(usage)
	if err != nil {
		t.Fatal(err)
	}
	template := &pkix.CertificateTemplate{
		Subject: subject, PublicKey: public, SerialNumber: big.NewInt(issuedSerial),
		NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(to),
		Extensions: append(pkix.Extensions{constraints, ku}, more...),
	}
	by, signer := (*pkix.Certificate)(nil), crypto.Signer(k)
	if parent != nil {
		by, signer = parent.c, parent.k
	}
	c, err := pkix.CreateCertificate(template, by, signer, nil)
	if err != nil {
		t.Fatal(err)
	}
	return issued{c, k}
}

func listBy(t *testing.T, by issued, certs ...*pkix.Certificate) *pkix.CRL {
	t.Helper()
	template := &pkix.CRLTemplate{ThisUpdate: time.Now().Add(-time.Minute), NextUpdate: time.Now().Add(time.Hour), Number: big.NewInt(1)}
	for _, c := range certs {
		template.Entries = append(template.Entries, pkix.RevocationEntry{SerialNumber: c.SerialNumber, RevocationDate: time.Now().Add(-time.Minute)})
	}
	l, err := pkix.CreateCRL(template, by.c, by.k, nil)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

const (
	caUsage     = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	signs       = x509.KeyUsageDigitalSignature
	doesNotSign = x509.KeyUsageKeyAgreement
)

func messageFrom(t *testing.T, signers ...issued) []byte {
	t.Helper()
	var list []cms.Signer
	for _, s := range signers {
		list = append(list, cms.Signer{PKIXCertificate: s.c, Key: s.k})
	}
	msg, err := cms.SignBytes([]byte("a letter"), list, nil)
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

// A revocation is reported whatever else is wrong with the certificate, and
// the other fault stays the reason the signer is not trusted.
func TestRevokedWithOtherFault(t *testing.T) {
	root := issueCert(t, nil, true, caUsage, time.Hour)
	constrained := pkix.Extension{ID: []int{2, 5, 29, 30}, Critical: true,
		// permittedSubtrees: the DNS name "invalid".
		Value: []byte{0x30, 0x0d, 0xa0, 0x0b, 0x30, 0x09, 0x82, 0x07, 'i', 'n', 'v', 'a', 'l', 'i', 'd'}}
	narrow := issueCert(t, &root, true, caUsage, time.Hour, constrained)
	outside := pkix.Extension{ID: []int{2, 5, 29, 17}, Value: []byte{0x30, 0x0d, 0x82, 0x0b, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'o', 'r', 'g'}}
	serverOnly := pkix.Extension{ID: []int{2, 5, 29, 37}, Value: []byte{0x30, 0x0a, 0x06, 0x08, 0x2b, 6, 1, 5, 5, 7, 3, 1}}

	for name, c := range map[string]struct {
		by     issued
		leaf   issued
		usages []x509.ExtKeyUsage
	}{
		"key usage":          {root, issueCert(t, &root, false, doesNotSign, time.Hour), nil},
		"expired":            {root, issueCert(t, &root, false, signs, -time.Hour), nil},
		"expired and unfit":  {root, issueCert(t, &root, false, doesNotSign, -time.Hour), nil},
		"extended key usage": {root, issueCert(t, &root, false, signs, time.Hour, serverOnly), nil},
		"unknown purpose":    {root, issueCert(t, &root, false, signs, time.Hour), []x509.ExtKeyUsage{1000}},
		"name constraints":   {narrow, issueCert(t, &narrow, false, signs, time.Hour, outside), nil},
	} {
		msg := messageFrom(t, c.leaf)
		for _, revoked := range []bool{true, false} {
			var named []*pkix.Certificate
			// Not named is not yet good: a list issued after the expiry says
			// nothing by its silence, and no list covers the narrow authority.
			want := cms.RevocationGood
			if strings.HasPrefix(name, "expired") || c.by.c != root.c {
				want = cms.RevocationUnknown
			}
			if revoked {
				named, want = []*pkix.Certificate{c.leaf.c}, cms.RevocationRevoked
			}
			opts := &cms.VerifyOptions{
				PKIXRoots: []*pkix.Certificate{root.c}, PKIXIntermediates: []*pkix.Certificate{narrow.c},
				CRLs: []*pkix.CRL{listBy(t, c.by, named...)}, KeyUsages: c.usages,
				Revocation: validate.RequireEndEntity,
			}
			_, res, err := cms.VerifyBytes(msg, opts)
			if res == nil || len(res.Signers) != 1 {
				t.Fatal(name, err)
			}
			s := res.Signers[0]
			if err == nil || !s.SignatureValid || s.Trusted() || s.Chain != cms.ChainUntrusted && s.Chain != cms.ChainUnknown ||
				s.Revocation != want || len(s.Chains) != 0 {
				t.Error(name, revoked, s.Chain, s.Revocation, err)
			}
		}
		// A list nobody trusted vouches for says nothing.
		forger := issueCert(t, nil, true, caUsage, time.Hour)
		forger.c.Subject = c.by.c.Subject
		_, res, _ := cms.VerifyBytes(msg, &cms.VerifyOptions{PKIXRoots: []*pkix.Certificate{root.c}, PKIXIntermediates: []*pkix.Certificate{narrow.c},
			CRLs: []*pkix.CRL{listBy(t, forger, c.leaf.c)}, KeyUsages: c.usages})
		if r := res.Signers[0].Revocation; r != cms.RevocationUnknown {
			t.Error(name, "forged list:", r)
		}
	}

	// A revoked authority above a signer that may not sign.
	middle := issueCert(t, &root, true, caUsage, time.Hour)
	leaf := issueCert(t, &middle, false, doesNotSign, time.Hour)
	_, res, err := cms.VerifyBytes(messageFrom(t, leaf), &cms.VerifyOptions{
		PKIXRoots: []*pkix.Certificate{root.c}, PKIXIntermediates: []*pkix.Certificate{middle.c},
		CRLs: []*pkix.CRL{listBy(t, root, middle.c)},
	})
	if s := res.Signers[0]; err == nil || s.Chain != cms.ChainUntrusted || s.Revocation != cms.RevocationRevoked {
		t.Error("revoked authority:", s.Chain, s.Revocation, err)
	}
}

// Signers that may not sign cost a path validation each, and all of them draw
// on the one budget of the message.
func TestUnfitSignersAreBounded(t *testing.T) {
	root := issueCert(t, nil, true, caUsage, time.Hour)
	var signers []issued
	for range 8 {
		signers = append(signers, issueCert(t, &root, false, doesNotSign, time.Hour))
	}
	_, res, err := cms.VerifyBytes(messageFrom(t, signers...), &cms.VerifyOptions{
		PKIXRoots: []*pkix.Certificate{root.c}, CRLs: []*pkix.CRL{listBy(t, root)},
		PathLimits: validate.Limits{MaxSearchSteps: 3},
	})
	if err == nil || res == nil {
		t.Fatal(err)
	}
	validated, stopped := 0, 0
	for _, s := range res.Signers {
		switch {
		case s.PathReport.LimitReached && s.Revocation == cms.RevocationUnknown:
			stopped++
		case s.Revocation == cms.RevocationGood:
			validated++
		}
		if s.Chain != cms.ChainUntrusted {
			t.Error("chain:", s.Chain)
		}
	}
	if validated != 3 || stopped != 5 {
		t.Error("validated", validated, "stopped", stopped)
	}
}
