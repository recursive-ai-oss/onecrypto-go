package ades_test

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/xmldsig"
)

// An archive time-stamp dates what comes before it, and no time-stamp that was
// added after it (EN 319 102-1 section 5.6.2.3).
func TestTimestampAppendedAfterArchive(t *testing.T) {
	p := newPKI(t)
	other, err := p.ca.IssueTimeStamping("Other TSA")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	forged, signerRevoked, archived, tsaRevoked, verified := now.Add(1*time.Hour), now.Add(2*time.Hour), now.Add(3*time.Hour), now.Add(4*time.Hour), now.Add(5*time.Hour)
	clock := archived
	build := &ades.VerifyOptions{Roots: []*x509.Certificate{p.root}, CRLs: [][]byte{p.crl}, Time: archived.Add(time.Minute)}
	doc, err := ades.SignXAdES(context.Background(), []byte(invoice), p.signer, &ades.XAdESOptions{Level: ades.LevelLTA, Timestamper: timestamperAt(t, p.tsaID, &clock), Validation: build})
	if err != nil {
		t.Fatal(err)
	}
	authority, err := pkix.NewAuthority(p.ca.Certificate, p.ca.PrivateKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	crl, err := authority.CreateCRL(&pkix.CRLTemplate{ThisUpdate: tsaRevoked.Add(time.Minute), NextUpdate: now.Add(72 * time.Hour), Number: big.NewInt(now.Unix() + 100),
		Entries: []pkix.RevocationEntry{
			{SerialNumber: p.id.Certificate.SerialNumber, RevocationDate: signerRevoked, Reason: 1, HasReason: true},
			{SerialNumber: other.Certificate.SerialNumber, RevocationDate: tsaRevoked, Reason: 1, HasReason: true},
		}})
	if err != nil {
		t.Fatal(err)
	}
	verify := &ades.VerifyOptions{Roots: []*x509.Certificate{p.root}, CRLs: [][]byte{crl.Raw}, Time: verified}
	check := func(what string, data []byte) *ades.XAdESSignature {
		s, err := one(t, data, verify)
		if s.Indication != ades.Indeterminate || s.SubIndication != ades.RevokedNoProof {
			t.Error(what, s.Indication, s.SubIndication, err)
		}
		return s
	}
	check("as signed", doc)

	d, err := xmldsig.Parse(doc, xmldsig.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	const xa = "http://uri.etsi.org/01903/v1.3.2#"
	sig := d.Signatures()[0]
	value, _ := sig.Child(xmldsig.Namespace, "SignatureValue")
	octets, err := value.Canonicalize(xmldsig.ExclusiveC14N)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(octets)
	token, err := timestamperAt(t, other, &forged).Timestamp(context.Background(), crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	var unsigned xmldsig.Element
	for _, o := range sig.Children() {
		if q, ok := o.Child(xa, "QualifyingProperties"); ok {
			u, _ := q.Child(xa, "UnsignedProperties")
			unsigned, _ = u.Child(xa, "UnsignedSignatureProperties")
		}
	}
	added, err := d.Insert(unsigned, []byte(`<x:SignatureTimeStamp xmlns:x="`+xa+`"><c:CanonicalizationMethod xmlns:c="`+xmldsig.Namespace+`" Algorithm="`+xmldsig.ExclusiveC14N+`"></c:CanonicalizationMethod><x:EncapsulatedTimeStamp>`+base64.StdEncoding.EncodeToString(token)+`</x:EncapsulatedTimeStamp></x:SignatureTimeStamp>`))
	if err != nil {
		t.Fatal(err)
	}
	s := check("with an appended time-stamp", added.Bytes())
	if n := len(s.Timestamps); n != 3 || s.Timestamps[2].Status != ades.Failed || s.Timestamps[0].Status != ades.Passed {
		t.Error("time-stamps:", n)
	}
}
