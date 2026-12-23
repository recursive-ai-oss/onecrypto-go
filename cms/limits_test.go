package cms_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math"
	"math/big"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/mlkem"
	"recursiveai.org/go/onecrypto/ocsp"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
	"recursiveai.org/go/onecrypto/policy"
)

type holder struct {
	c *pkix.Certificate
	k crypto.Signer
}

// certifyWith makes a certificate for key, self-signed when by is nil.
func certifyWith(t *testing.T, name string, by *holder, key crypto.Signer, serial int64, ca bool) holder {
	t.Helper()
	if key == nil {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		key = k
	}
	usage := x509.KeyUsageDigitalSignature
	var extensions pkix.Extensions
	if ca {
		usage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		constraints, err := pkix.BasicConstraints{CA: true}.Extension()
		if err != nil {
			t.Fatal(err)
		}
		extensions = append(extensions, constraints)
	}
	bits, err := pkix.KeyUsageExtension(usage)
	if err != nil {
		t.Fatal(err)
	}
	subject, err := pkix.ParseNameString("CN=" + name)
	if err != nil {
		t.Fatal(err)
	}
	public, err := pkix.NewPublicKeyInfo(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	var parent *pkix.Certificate
	signer := key
	if by != nil {
		parent, signer = by.c, by.k
	}
	c, err := pkix.CreateCertificate(&pkix.CertificateTemplate{
		Subject: subject, PublicKey: public, SerialNumber: big.NewInt(serial), Extensions: append(extensions, bits),
		NotBefore: time.Now().Add(-100 * time.Hour), NotAfter: time.Now().Add(100 * time.Hour),
	}, parent, signer, nil)
	if err != nil {
		t.Fatal(err)
	}
	return holder{c, key}
}

func signedBy(t *testing.T, signers ...holder) []byte {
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

// All signers of a message draw on one budget, so that the sender cannot
// multiply the work by adding signers.
func TestOneSignatureBudget(t *testing.T) {
	root := certifyWith(t, "root", nil, nil, 1, true)
	var signers []holder
	for i := range 3 {
		signers = append(signers, certifyWith(t, "signer", &root, nil, int64(10+i), false))
	}
	msg := signedBy(t, signers...)
	o := &cms.VerifyOptions{PKIXRoots: []*pkix.Certificate{root.c}, AllowUnknownRevocation: true}
	if _, _, err := cms.VerifyBytes(msg, o); err != nil {
		t.Fatal(err)
	}
	o.PathLimits.MaxSignatures = 2
	_, res, err := cms.VerifyBytes(msg, o)
	if !errors.Is(err, onecrypto.ErrLimit) {
		t.Fatal("not a limit:", err)
	}
	trusted := 0
	for _, s := range res.Signers {
		if s.Trusted() {
			trusted++
		}
	}
	if trusted != 2 {
		t.Error("trusted signers:", trusted)
	}
}

// Lists the message carries take no room from the caller's response.
func TestMessageListsAndCallerResponse(t *testing.T) {
	root := certifyWith(t, "root", nil, nil, 1, true)
	leaf := certifyWith(t, "signer", &root, nil, 2, false)
	now := time.Now()
	s := ocsp.SingleResponse{Certificate: leaf.c}
	s.Status, s.ThisUpdate, s.NextUpdate, s.RevokedAt = pkix.OCSPRevoked, now.Add(-time.Minute), now.Add(time.Hour), now.Add(-time.Hour)
	raw, err := ocsp.CreateResponse(&ocsp.ResponseTemplate{Issuer: root.c, ProducedAt: now.Add(-time.Minute), Responses: []ocsp.SingleResponse{s}}, root.k, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := pkix.ParseOCSPResponse(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	var lists [][]byte
	for i := range 64 {
		l, err := pkix.CreateCRL(&pkix.CRLTemplate{ThisUpdate: now.Add(-time.Duration(100-i) * time.Minute), NextUpdate: now.Add(time.Hour), Number: big.NewInt(int64(i + 1))}, root.c, root.k, nil)
		if err != nil {
			t.Fatal(err)
		}
		lists = append(lists, l.Raw)
	}
	msg, err := cms.Augment(signedBy(t, leaf), cms.Additions{CRLs: lists}, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	_, res, err := cms.VerifyBytes(msg, &cms.VerifyOptions{PKIXRoots: []*pkix.Certificate{root.c}, OCSP: []*pkix.OCSPBasicResponse{response.Basic}})
	if err == nil || res.Signers[0].Revocation != cms.RevocationRevoked {
		t.Error(res.Signers[0].Revocation, err)
	}
}

// Another certificate with the signer's identifier and key does not take the
// place of the revoked one.
func TestRevokedSignerStaysRevoked(t *testing.T) {
	root := certifyWith(t, "root", nil, nil, 1, true)
	leaf := certifyWith(t, "signer", &root, nil, 2, false)
	// Its issuer has the root's name.
	other := certifyWith(t, "root", nil, nil, 1, true)
	fake := certifyWith(t, "impostor", &other, leaf.k, 2, false)
	now := time.Now()
	l, err := pkix.CreateCRL(&pkix.CRLTemplate{ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour), Number: big.NewInt(1),
		Entries: []pkix.RevocationEntry{{SerialNumber: leaf.c.SerialNumber, RevocationDate: now.Add(-time.Hour)}}}, root.c, root.k, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, res, err := cms.VerifyBytes(signedBy(t, leaf), &cms.VerifyOptions{
		PKIXRoots: []*pkix.Certificate{root.c}, PKIXCertificates: []*pkix.Certificate{fake.c}, CRLs: []*pkix.CRL{l},
		Revocation: validate.RequireAll,
	})
	r := res.Signers[0]
	if err == nil || r.Revocation != cms.RevocationRevoked || r.PKIXCertificate.Subject.String() != leaf.c.Subject.String() {
		t.Error(r.Revocation, r.PKIXCertificate.Subject, err)
	}
}

func TestCNSA2MLKEM1024(t *testing.T) {
	key, err := mlkem.GenerateKey(mlkem.MLKEM1024())
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := pqCertificate(t, key.Public(), x509.KeyUsageKeyEncipherment)
	msg, err := cms.EncryptBytes([]byte("a letter"), []cms.Recipient{{PKIXCertificate: leaf}}, &cms.EncryptOptions{Policy: policy.CNSA2()})
	if err != nil {
		t.Fatal(err)
	}
	plain, _, err := cms.DecryptBytes(msg, []cms.RecipientKey{{PKIXCertificate: leaf, Key: key}}, &cms.DecryptOptions{AllowUnauthenticated: true, Policy: policy.CNSA2()})
	if err != nil || string(plain) != "a letter" {
		t.Error(err)
	}
}

// A limit of the largest integer is no limit, not an empty content.
func TestLargestLimits(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := policy.Standard()
	p.Limits.MaxContentSize, p.Limits.MaxMessageOverhead = math.MaxInt64, math.MaxInt
	content := []byte("a letter of more than one cipher block")

	ca, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := certifyWith(t, "root", nil, ca, 1, true)
	publicInfo, err := pkix.NewPublicKeyInfo(public)
	if err != nil {
		t.Fatal(err)
	}
	name, err := pkix.ParseNameString("CN=bare")
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := pkix.CreateCertificate(&pkix.CertificateTemplate{Subject: name, PublicKey: publicInfo,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}, root.c, root.k, nil)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := cms.SignBytes(content, []cms.Signer{{PKIXCertificate: leaf, Key: private, NoSignedAttributes: true}}, &cms.SignOptions{Detached: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cms.VerifyDetached(bytes.NewReader(signature), bytes.NewReader(content), &cms.VerifyOptions{SignatureOnly: true, Policy: p}); err != nil {
		t.Error("detached:", err)
	}

	mlk, err := mlkem.GenerateKey(mlkem.MLKEM768())
	if err != nil {
		t.Fatal(err)
	}
	recipient, _ := pqCertificate(t, mlk.Public(), x509.KeyUsageKeyEncipherment)
	for _, cipher := range []policy.Algorithm{policy.AES128CCM, policy.AES256CBC} {
		msg, err := cms.EncryptBytes(content, []cms.Recipient{{PKIXCertificate: recipient}}, &cms.EncryptOptions{Cipher: cipher, Policy: p})
		if err != nil {
			t.Fatal(cipher, err)
		}
		plain, _, err := cms.DecryptBytes(msg, []cms.RecipientKey{{PKIXCertificate: recipient, Key: mlk}}, &cms.DecryptOptions{AllowUnauthenticated: true, Policy: p})
		if err != nil || !bytes.Equal(plain, content) {
			t.Errorf("%v: %d octets, %v", cipher, len(plain), err)
		}
	}
}
