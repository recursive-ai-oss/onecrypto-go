package ades_test

import (
	"context"
	"crypto/x509"
	"encoding/xml"
	"fmt"
	"log"
	"strings"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/xmldsig"
)

func TestProofsOfExistence(t *testing.T) {
	p := newPKI(t)
	stamped := p.sign(t, invoice, p.options(ades.LevelT))
	plain := p.sign(t, invoice, nil)
	before := time.Now()
	time.Sleep(1100 * time.Millisecond)
	list, err := p.ca.Revoke(pkix.ReasonKeyCompromise, p.id.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	trust := func(change func(*ades.VerifyOptions)) *ades.VerifyOptions {
		o := &ades.VerifyOptions{Roots: []*x509.Certificate{p.root}, CRLs: [][]byte{list.Raw}}
		if change != nil {
			change(o)
		}
		return o
	}
	for name, c := range map[string]struct {
		document []byte
		change   func(*ades.VerifyOptions)
		sub      ades.SubIndication
	}{
		"time-stamped before":       {stamped, nil, ""},
		"with time":                 {stamped, func(o *ades.VerifyOptions) { o.Process = ades.ProcessWithTime }, ""},
		"basic takes no time-stamp": {stamped, func(o *ades.VerifyOptions) { o.Process = ades.ProcessBasic }, ades.RevokedNoProof},
		"no proof":                  {plain, nil, ades.RevokedNoProof},
		"a proof of the caller":     {plain, func(o *ades.VerifyOptions) { o.Proofs = []time.Time{before} }, ""},
		"basic takes no proof": {plain, func(o *ades.VerifyOptions) {
			o.Proofs, o.Process = []time.Time{before}, ades.ProcessBasic
		}, ades.RevokedNoProof},
		"a proof that is too late": {plain, func(o *ades.VerifyOptions) { o.Proofs = []time.Time{time.Now().Add(time.Second)} }, ades.RevokedNoProof},
	} {
		s, _ := one(t, c.document, trust(c.change))
		if s.SubIndication != c.sub {
			t.Errorf("%s: %s %s", name, s.Indication, s.SubIndication)
		}
	}

	// A time-stamp over another signature proves nothing and is not fatal.
	other := string(p.sign(t, strings.Replace(invoice, "100", "200", 1), &ades.XAdESOptions{Level: ades.LevelT, Timestamper: p.tsa}))
	token := func(document string) string {
		_, rest, ok := strings.Cut(document, "<xades:EncapsulatedTimeStamp")
		_, rest, _ = strings.Cut(rest, ">")
		value, _, _ := strings.Cut(rest, "<")
		if !ok {
			t.Fatal("no time-stamp")
		}
		return value
	}
	moved := []byte(strings.Replace(string(stamped), token(string(stamped)), token(other), 1))
	s, _ := one(t, moved, trust(nil))
	if s.SubIndication != ades.RevokedNoProof || len(s.Timestamps) != 1 || s.Timestamps[0].Status != ades.Failed || s.Level != ades.LevelB {
		t.Error("moved time-stamp:", s.SubIndication, s.Level)
	}
	s, err = one(t, moved, p.trust())
	if err != nil || s.Timestamps[0].Status != ades.Failed {
		t.Error("moved time-stamp, nothing revoked:", err)
	}
}

func TestConstraints(t *testing.T) {
	p := newPKI(t)
	signed := p.sign(t, invoice, p.options(ades.LevelT))
	o := p.trust()
	o.MaxTimestamps, o.RequireSigningTime = 1, true
	if _, err := one(t, signed, o); err != nil {
		t.Error(err)
	}
	o.ClockSkew, o.Time = -1, time.Now().Add(-time.Hour)
	if s, _ := one(t, signed, o); s.Timestamps[0].Status != ades.Failed {
		t.Error("a time-stamp from the future passed")
	}
}

func TestReport(t *testing.T) {
	p := newPKI(t)
	res, err := ades.VerifyXAdES(p.sign(t, invoice, p.options(ades.LevelT)), p.trust())
	if err != nil {
		t.Fatal(err)
	}
	report, err := res.Report()
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		XMLName xml.Name
		Status  []string `xml:"SignatureValidationReport>SignatureValidationStatus>MainIndication"`
		Objects []string `xml:"SignatureValidationObjects>ValidationObject>ObjectType"`
	}
	if err := xml.Unmarshal(report, &v); err != nil {
		t.Fatal(err)
	}
	if v.XMLName.Local != "ValidationReport" || len(v.Status) != 1 || v.Status[0] != "urn:etsi:019102:mainindication:total-passed" || len(v.Objects) != 2 {
		t.Errorf("%s", report)
	}
	if _, err := (&ades.XAdESResult{}).Report(); err == nil {
		t.Error("a report of nothing")
	}
}

func ExampleXAdESResult_Report() {
	ca, err := pkix.CreateCA("Example Root")
	if err != nil {
		log.Fatal(err)
	}
	id, err := ca.IssueSigner("signer@example.org")
	if err != nil {
		log.Fatal(err)
	}
	certificate, err := id.Certificate.X509()
	if err != nil {
		log.Fatal(err)
	}
	signed, err := ades.SignXAdES(context.Background(), []byte(`<a/>`), xmldsig.Signer{Key: id.PrivateKey, Certificate: certificate}, nil)
	if err != nil {
		log.Fatal(err)
	}
	// Without anchors the answer is INDETERMINATE, and the report says so.
	result, _ := ades.VerifyXAdES(signed, nil)
	report, err := result.Report()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(strings.Contains(string(report), "urn:etsi:019102:mainindication:indeterminate"))
	// Output: true
}
