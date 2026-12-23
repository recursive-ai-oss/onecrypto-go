package ades_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"strings"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/xmldsig"
)

// revokedCA is a root, an intermediate CA it has revoked, the lists that say
// so, and unsigned data that whoever holds the intermediate's key can add to a
// signature to use up the work spent on revocation data.
type revokedCA struct {
	root      *x509.Certificate
	inter     *pkix.Identity
	rootID    *pkix.Identity
	crls      [][]byte
	junkCerts []*x509.Certificate
	junkCRLs  [][]byte
	at        time.Time
}

func newRevokedCA(t *testing.T) *revokedCA {
	t.Helper()
	check := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	root, err := pkix.CreateCA("Root")
	check(err)
	namesake, err := pkix.CreateCA("Inter")
	check(err)
	now := time.Now().UTC().Truncate(time.Second)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	public, err := pkix.NewPublicKeyInfo(&key.PublicKey)
	check(err)
	constraints, err := pkix.BasicConstraints{CA: true}.Extension()
	check(err)
	usage, err := pkix.KeyUsageExtension(x509.KeyUsageCertSign | x509.KeyUsageCRLSign)
	check(err)
	inter, err := pkix.CreateCertificate(&pkix.CertificateTemplate{
		Subject: namesake.Certificate.Subject, PublicKey: public, NotBefore: now, NotAfter: now.Add(240 * time.Hour),
		Extensions: pkix.Extensions{constraints, usage},
	}, root.Certificate, root.PrivateKey, nil)
	check(err)
	r := &revokedCA{root: certificate(t, root.Certificate), inter: &pkix.Identity{Certificate: inter, PrivateKey: key}, rootID: root, at: now.Add(time.Minute)}
	list := func(ca *pkix.Identity, n int64, entries ...pkix.RevocationEntry) []byte {
		a, err := pkix.NewAuthority(ca.Certificate, ca.PrivateKey, nil)
		check(err)
		c, err := a.CreateCRL(&pkix.CRLTemplate{ThisUpdate: now, NextUpdate: now.Add(72 * time.Hour), Number: big.NewInt(n), Entries: entries})
		check(err)
		return c.Raw
	}
	r.crls = [][]byte{
		list(root, 2, pkix.RevocationEntry{SerialNumber: inter.SerialNumber, RevocationDate: now, Reason: 1, HasReason: true}),
		list(r.inter, 1),
	}
	for range 8 {
		c, err := pkix.CreateCA("Inter")
		check(err)
		r.junkCerts = append(r.junkCerts, certificate(t, c.Certificate))
	}
	for i := range 255 {
		r.junkCRLs = append(r.junkCRLs, list(namesake, int64(100+i)))
	}
	return r
}

func (r *revokedCA) options(allow bool) *ades.VerifyOptions {
	return &ades.VerifyOptions{
		Roots: []*x509.Certificate{r.root}, CRLs: crls(r.crls...), Time: r.at, AllowUnknownRevocation: allow,
	}
}

func (r *revokedCA) stuffCMS(t *testing.T, message []byte) []byte {
	t.Helper()
	out, err := cms.Augment(message, cms.Additions{Certificates: r.junkCerts, CRLs: r.junkCRLs}, policyLimits)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (r *revokedCA) stuffStore() ades.PDFStore {
	var s ades.PDFStore
	for _, c := range r.junkCerts {
		s.Certificates = append(s.Certificates, c.Raw)
	}
	s.CRLs = r.junkCRLs
	return s
}

// Unsigned data that uses up the work on revocation data must not get a
// signature under a revoked CA accepted, whatever the options allow.
func TestRevokedCAWithStuffing(t *testing.T) {
	r := newRevokedCA(t)
	leaf, err := r.inter.IssueSigner("signer@example.org")
	if err != nil {
		t.Fatal(err)
	}
	chain := []*x509.Certificate{certificate(t, r.inter.Certificate)}
	xadesSigner := xmldsig.Signer{Key: leaf.PrivateKey, Certificate: certificate(t, leaf.Certificate), Chain: chain}
	cmsSigner := cms.Signer{Key: leaf.PrivateKey, Certificate: certificate(t, leaf.Certificate), Chain: chain}
	doc, err := ades.SignXAdES(context.Background(), []byte(invoice), xadesSigner, nil)
	if err != nil {
		t.Fatal(err)
	}
	message, err := ades.SignCAdES(context.Background(), []byte(invoice), cmsSigner, nil)
	if err != nil {
		t.Fatal(err)
	}
	contents, err := ades.SignPAdES(context.Background(), bytes.NewReader([]byte(invoice)), cmsSigner, nil)
	if err != nil {
		t.Fatal(err)
	}
	frag := values(rawCertificates(r.junkCerts), r.junkCRLs)
	for _, allow := range []bool{false, true} {
		for _, stuffed := range []bool{false, true} {
			d, m, store := doc, message, ades.PDFStore{}
			if stuffed {
				d, m, store = stuff(doc, frag), r.stuffCMS(t, message), r.stuffStore()
			}
			x, err := one(t, d, r.options(allow))
			// The caller's list is read whatever the signature carries.
			if err == nil || x.Indication == ades.TotalPassed || x.Revocation != ades.RevocationRevoked {
				t.Error("XAdES", allow, stuffed, x.Indication, x.SubIndication, x.Revocation)
			}
			c, err := ades.VerifyCAdES(m, nil, r.options(allow))
			if c == nil || err == nil || c.Signatures[0].Indication == ades.TotalPassed || c.Signatures[0].Revocation != ades.RevocationRevoked {
				t.Error("CAdES", allow, stuffed, err)
			}
			p, err := ades.VerifyPAdES([]ades.PDFSignature{pdfSignature(contents, []byte(invoice))}, store, r.options(allow))
			if p == nil || err == nil || p.Signatures[0].Indication == ades.TotalPassed || p.Signatures[0].Revocation != ades.RevocationRevoked {
				t.Error("PAdES", allow, stuffed, err)
			}
		}
	}
}

// The same for the authority of a time-stamp.
func TestRevokedTimestampCAWithStuffing(t *testing.T) {
	r := newRevokedCA(t)
	tsa, err := r.inter.IssueTimeStamping("TSA")
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := r.rootID.IssueSigner("signer@example.org")
	if err != nil {
		t.Fatal(err)
	}
	stamper := timestamper(t, tsa)
	inter := certificate(t, r.inter.Certificate)
	ctx := context.Background()
	doc, err := ades.SignXAdES(ctx, []byte(invoice), xmldsig.Signer{Key: leaf.PrivateKey, Certificate: certificate(t, leaf.Certificate)},
		&ades.XAdESOptions{Level: ades.LevelT, Timestamper: stamper})
	if err != nil {
		t.Fatal(err)
	}
	cmsSigner := cms.Signer{Key: leaf.PrivateKey, Certificate: certificate(t, leaf.Certificate)}
	message, err := ades.SignCAdES(ctx, []byte(invoice), cmsSigner, &ades.CAdESOptions{Level: ades.LevelT, Timestamper: stamper})
	if err != nil {
		t.Fatal(err)
	}
	contents, err := ades.SignPAdES(ctx, bytes.NewReader([]byte(invoice)), cmsSigner, &ades.CAdESOptions{Level: ades.LevelT, Timestamper: stamper})
	if err != nil {
		t.Fatal(err)
	}
	frag := values(rawCertificates(r.junkCerts), r.junkCRLs)
	for _, stuffed := range []bool{false, true} {
		d, m, store := doc, message, ades.PDFStore{}
		if stuffed {
			d, m, store = stuffStamped(t, doc, frag), r.stuffCMS(t, message), r.stuffStore()
		}
		o := r.options(true)
		o.Certificates = []*x509.Certificate{inter}
		stamp := func(format string, list []*ades.Timestamp) {
			if len(list) != 1 || list[0].Status != ades.Failed {
				t.Error(format, stuffed, "time-stamps:", len(list))
			}
		}
		x, _ := one(t, d, o)
		stamp("XAdES", x.Timestamps)
		c, err := ades.VerifyCAdES(m, nil, o)
		if c == nil {
			t.Fatal(err)
		}
		stamp("CAdES", c.Signatures[0].Timestamps)
		p, err := ades.VerifyPAdES([]ades.PDFSignature{pdfSignature(contents, []byte(invoice))}, store, o)
		if p == nil {
			t.Fatal(err)
		}
		stamp("PAdES", p.Signatures[0].Timestamps)
	}
}

func stuffStamped(t *testing.T, doc []byte, fragment string) []byte {
	from := strings.Index(fragment, "<x:CertificateValues>")
	to := strings.Index(fragment, "</x:UnsignedSignatureProperties>")
	inner := strings.ReplaceAll(fragment[from:to], "x:", "xades:")
	const end = "</xades:UnsignedSignatureProperties>"
	if !bytes.Contains(doc, []byte(end)) {
		t.Fatal("no unsigned properties")
	}
	return []byte(strings.Replace(string(doc), end, inner+end, 1))
}

// A signature that carries copies of the caller's own lists does not make them
// count as carried: they keep the room of what the caller gives.
func TestRevokedCAWithCopiedLists(t *testing.T) {
	r := newRevokedCA(t)
	leaf, err := r.inter.IssueSigner("signer@example.org")
	if err != nil {
		t.Fatal(err)
	}
	signer := cms.Signer{Key: leaf.PrivateKey, Certificate: certificate(t, leaf.Certificate),
		Chain: []*x509.Certificate{certificate(t, r.inter.Certificate)}}
	message, err := ades.SignCAdES(context.Background(), []byte(invoice), signer, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The junk comes first, ahead of the copies.
	lists := append(append([][]byte{}, r.junkCRLs[:250]...), r.crls...)
	message, err = cms.Augment(message, cms.Additions{Certificates: r.junkCerts, CRLs: lists}, policyLimits)
	if err != nil {
		t.Fatal(err)
	}
	res, err := ades.VerifyCAdES(message, nil, r.options(true))
	if res == nil || err == nil || res.Signatures[0].Revocation != ades.RevocationRevoked {
		t.Error(err)
	}
}

// A list of the caller that cannot be checked leaves the status open, although
// an older one that can says good, and no option accepts that.
func TestUncheckedListIsNotAccepted(t *testing.T) {
	p := newPKI(t)
	doc := p.sign(t, invoice, nil)
	revoked, err := p.ca.Revoke(1, p.id.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	// ecdsa-with-SHA256 becomes an identifier that names nothing.
	algorithm := []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02}
	unknown := bytes.ReplaceAll(revoked.Raw, algorithm, append(algorithm[:len(algorithm)-1:len(algorithm)-1], 0x09))
	if bytes.Equal(unknown, revoked.Raw) {
		t.Fatal("no algorithm identifier")
	}
	o := p.trust()
	o.AllowUnknownRevocation = true
	if _, err := one(t, doc, o); err != nil {
		t.Fatal(err)
	}
	o.CRLs = append(o.CRLs, crls(unknown)...)
	s, err := one(t, doc, o)
	if err == nil || s.Indication != ades.Indeterminate || s.Revocation != ades.RevocationUnknown {
		t.Error(err, s.Indication, s.SubIndication, s.Revocation)
	}
}
