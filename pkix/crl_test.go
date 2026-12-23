package pkix_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	stdpkix "crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"os"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/pkix"
)

func fixture(t testing.TB, name string) []byte {
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func certificate(t testing.TB, name string) *pkix.Certificate {
	c, err := pkix.ParseCertificate(fixture(t, name), nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCRLFromOpenSSL(t *testing.T) {
	ca, leaf := certificate(t, "ca.der"), certificate(t, "leaf.der")
	l, err := pkix.ParseCRL(fixture(t, "crl.der"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.VerifySignature(ca.PublicKey, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := leaf.VerifySignature(ca.PublicKey, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := l.VerifySignature(leaf.PublicKey, nil); !errors.Is(err, onecrypto.ErrTampered) {
		t.Fatal("wrong key:", err)
	}
	number, err := l.Extensions.CRLNumber()
	if err != nil || number.Int64() != 7 || l.Len() != 1 || l.Version != 2 {
		t.Fatal(number, l.Len(), l.Version, err)
	}
	e, ok := l.Lookup(leaf.Issuer, leaf.SerialNumber)
	if !ok {
		t.Fatal("revoked certificate not found")
	}
	if r, present, err := e.Reason(); err != nil || !present || r != pkix.ReasonKeyCompromise {
		t.Fatal(r, present, err)
	}
	if _, ok := l.Lookup(leaf.Subject, leaf.SerialNumber); ok {
		t.Fatal("found under another issuer")
	}
	if _, ok := l.Lookup(leaf.Issuer, big.NewInt(1)); ok {
		t.Fatal("found another serial")
	}
	if u := l.UnknownCritical(); len(u) != 0 {
		t.Fatal(u)
	}
}

// A list made by crypto/x509, read here.
func TestCRLFromStandardLibrary(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	issuer := &x509.Certificate{Subject: stdpkix.Name{CommonName: "CA"}, KeyUsage: x509.KeyUsageCRLSign, SubjectKeyId: []byte{1}}
	var entries []x509.RevocationListEntry
	for i := range 3000 {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: big.NewInt(int64(i + 1)), RevocationTime: now})
	}
	raw, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(9), ThisUpdate: now,
		NextUpdate: now.Add(time.Hour), RevokedCertificateEntries: entries}, issuer, key)
	if err != nil {
		t.Fatal(err)
	}
	l, err := pkix.ParseCRL(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if l.Len() != 3000 || !l.ThisUpdate.Equal(now) || !l.NextUpdate.Equal(now.Add(time.Hour)) {
		t.Fatal(l.Len(), l.ThisUpdate, l.NextUpdate)
	}
	i := 0
	for e := range l.Entries() {
		i++
		if e.SerialNumber.Int64() != int64(i) || e.Issuer != nil {
			t.Fatal(i, e)
		}
	}
	if i != 3000 {
		t.Fatal(i)
	}
	if _, err := pkix.ParseCRL(raw, &pkix.ParseOptions{MaxCRLSize: len(raw) - 1}); !errors.Is(err, onecrypto.ErrLimit) {
		t.Fatal(err)
	}
}

func TestMalformedCRL(t *testing.T) {
	raw := fixture(t, "crl.der")
	for i := range len(raw) {
		if _, err := pkix.ParseCRL(raw[:i], nil); !errors.Is(err, onecrypto.ErrFormat) {
			t.Fatal(i, err)
		}
	}
	if _, err := pkix.ParseCRL(append(bytes.Clone(raw), 0), nil); !errors.Is(err, onecrypto.ErrFormat) {
		t.Fatal("trailing data:", err)
	}
	// Any altered octet either stops the parse or the signature.
	ca := certificate(t, "ca.der")
	for i := range len(raw) {
		altered := bytes.Clone(raw)
		altered[i] ^= 1
		l, err := pkix.ParseCRL(altered, nil)
		if err != nil {
			continue
		}
		// The outer length octets are not signed.
		if _, err := l.VerifySignature(ca.PublicKey, nil); err == nil && i > 3 {
			t.Fatal("altered octet", i, "accepted")
		}
	}
}

func TestExtensions(t *testing.T) {
	leaf := certificate(t, "leaf.der")
	x := leaf.Extensions
	bc, err := x.BasicConstraints()
	if err != nil || bc == nil || bc.CA || bc.PathLen != nil {
		t.Fatal(bc, err)
	}
	ca := certificate(t, "ca.der")
	if bc, err := ca.Extensions.BasicConstraints(); err != nil || !bc.CA || *bc.PathLen != 1 {
		t.Fatal(bc, err)
	}
	if u, ok, err := ca.KeyUsage(); err != nil || !ok || u != x509.KeyUsageDigitalSignature|x509.KeyUsageCertSign|x509.KeyUsageCRLSign {
		t.Fatal(u, ok, err)
	}
	alt, err := x.SubjectAltNames()
	if err != nil || len(alt) != 2 || alt[0].Text != "leaf.example" || !bytes.Equal(alt[1].IP, []byte{192, 0, 2, 1}) {
		t.Fatal(alt, err)
	}
	akid, err := x.AuthorityKeyID()
	skid, _ := ca.SubjectKeyID()
	if err != nil || !bytes.Equal(akid.KeyID, skid) {
		t.Fatal(akid, err)
	}
	aia, err := x.AuthorityInfoAccess()
	if err != nil || len(aia) != 2 || !aia[0].Method.Equal(pkix.OIDAccessOCSP) || aia[1].Location.Text != "http://ca.example" {
		t.Fatal(aia, err)
	}
	dp, err := x.CRLDistributionPoints()
	if err != nil || len(dp) != 1 || dp[0].FullName[0].Text != "http://crl.example" {
		t.Fatal(dp, err)
	}
	if eku, err := x.ExtendedKeyUsage(); err != nil || len(eku) != 1 {
		t.Fatal(eku, err)
	}
	if n, err := x.NameConstraints(); n != nil || err != nil {
		t.Fatal(n, err)
	}
}

func TestNameMatch(t *testing.T) {
	name := func(tag uint32, text string) pkix.Name {
		var b der.Builder
		b.Sequence(func(b *der.Builder) {
			b.Set(func(b *der.Builder) {
				b.Sequence(func(b *der.Builder) {
					b.OID([]int{2, 5, 4, 3})
					b.Primitive(der.ClassUniversal, tag, []byte(text))
				})
			})
		})
		raw, err := b.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		n, err := pkix.ParseName(raw)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if !name(der.TagUTF8String, " Test   CA ").Match(name(der.TagPrintableString, "test ca")) {
		t.Error("equivalent names differ")
	}
	if name(der.TagUTF8String, "Test CA").Match(name(der.TagUTF8String, "TestCA")) {
		t.Error("different names match")
	}
	// Two unpaired surrogates both decode to U+FFFD.
	if name(der.TagBMPString, "\xd8\x00").Match(name(der.TagBMPString, "\xd8\x01")) {
		t.Error("broken strings match")
	}
}

func FuzzParseCRL(f *testing.F) {
	f.Add(fixture(f, "crl.der"))
	f.Fuzz(func(t *testing.T, data []byte) {
		l, err := pkix.ParseCRL(data, nil)
		if err != nil {
			return
		}
		n := 0
		for e := range l.Entries() {
			n++
			e.Reason()
			e.Extensions.InvalidityDate()
		}
		if n != l.Len() {
			t.Fatal("entries", n, l.Len())
		}
		readAll(l.Extensions)
		l.UnknownCritical()
		if _, err := pkix.ParseCRL(l.Raw, nil); err != nil {
			t.Fatal(err)
		}
	})
}

func readAll(x pkix.Extensions) {
	x.BasicConstraints()
	x.KeyUsage()
	x.ExtendedKeyUsage()
	x.SubjectAltNames()
	x.IssuerAltNames()
	x.SubjectKeyID()
	x.AuthorityKeyID()
	x.NameConstraints()
	x.Policies()
	x.PolicyMappings()
	x.PolicyConstraints()
	x.InhibitAnyPolicy()
	x.CRLDistributionPoints()
	x.FreshestCRL()
	x.IssuingDistributionPoint()
	x.AuthorityInfoAccess()
	x.SubjectInfoAccess()
	x.QCStatements()
	x.OCSPNoCheck()
	x.Nonce()
	x.CRLNumber()
	x.DeltaCRLIndicator()
	x.ReasonCode()
	x.InvalidityDate()
	x.CertificateIssuer()
	x.Duplicates()
	x.UnknownCritical()
}

func FuzzExtensionValues(f *testing.F) {
	for _, name := range []string{"ca.der", "leaf.der"} {
		for _, e := range certificate(f, name).Extensions {
			f.Add(e.Value)
		}
	}
	f.Fuzz(func(t *testing.T, value []byte) {
		for _, arc := range []int{14, 15, 17, 18, 19, 20, 21, 24, 27, 28, 29, 30, 31, 32, 33, 35, 36, 37, 46, 54} {
			readAll(pkix.Extensions{{ID: []int{2, 5, 29, arc}, Value: value}})
		}
		for _, id := range [][]int{{1, 3, 6, 1, 5, 5, 7, 1, 1}, {1, 3, 6, 1, 5, 5, 7, 1, 3}, {1, 3, 6, 1, 5, 5, 7, 1, 11},
			{1, 3, 6, 1, 5, 5, 7, 48, 1, 2}, {1, 3, 6, 1, 5, 5, 7, 48, 1, 5}} {
			readAll(pkix.Extensions{{ID: id, Value: value}})
		}
	})
}

func ExampleCRL_Lookup() {
	read := func(name string) []byte {
		data, err := os.ReadFile("testdata/" + name)
		if err != nil {
			panic(err)
		}
		return data
	}
	ca, _ := pkix.ParseCertificate(read("ca.der"), nil)
	leaf, _ := pkix.ParseCertificate(read("leaf.der"), nil)
	list, err := pkix.ParseCRL(read("crl.der"), nil)
	if err != nil {
		panic(err)
	}
	// The list counts only if its signature, scope and times are good.
	if _, err := list.VerifySignature(ca.PublicKey, nil); err != nil {
		panic(err)
	}
	if entry, found := list.Lookup(leaf.Issuer, leaf.SerialNumber); found {
		reason, _, _ := entry.Reason()
		fmt.Println("revoked:", reason)
	}
	// Output: revoked: keyCompromise
}
