package ades_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"strings"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/xmldsig"
)

// pki is a root with a signer, a time-stamping authority and its revocation
// list.
type pki struct {
	root   *x509.Certificate
	ca     *pkix.Identity
	signer xmldsig.Signer
	id     *pkix.Identity
	tsa    ades.Timestamper
	tsaID  *pkix.Identity
	crl    []byte
}

func certificate(t testing.TB, c *pkix.Certificate) *x509.Certificate {
	x, err := c.X509()
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func newPKI(t testing.TB) *pki {
	ca, err := pkix.NewCA("Test Root")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ca.IssueSigner("signer@example.org")
	if err != nil {
		t.Fatal(err)
	}
	authority, err := ca.IssueTimeStamping("Test TSA")
	if err != nil {
		t.Fatal(err)
	}
	crl, err := ca.Revoke(0)
	if err != nil {
		t.Fatal(err)
	}
	p := &pki{ca: ca, id: signer, crl: crl.Raw, root: certificate(t, ca.Certificate)}
	p.signer = xmldsig.Signer{Key: signer.PrivateKey, Certificate: certificate(t, signer.Certificate)}
	p.tsa, p.tsaID = timestamper(t, authority), authority
	return p
}

func timestamper(t testing.TB, id *pkix.Identity) ades.Timestamper {
	return timestamperAt(t, id, nil)
}

// timestamperAt states the time *at, or the present when at is nil.
func timestamperAt(t testing.TB, id *pkix.Identity, at *time.Time) ades.Timestamper {
	tsa := certificate(t, id.Certificate)
	return ades.TimestamperFunc(func(_ context.Context, hash crypto.Hash, digest []byte) ([]byte, error) {
		if hash != crypto.SHA256 {
			return nil, errors.New("SHA-256 only")
		}
		var b der.Builder
		b.Sequence(func(b *der.Builder) {
			b.Int64(1)
			b.OID(asn1.ObjectIdentifier{1, 2, 3, 4})
			b.Sequence(func(b *der.Builder) {
				b.Sequence(func(b *der.Builder) { b.OID(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}) })
				b.OctetString(digest)
			})
			b.Int64(7)
			now := time.Now()
			if at != nil {
				now = *at
			}
			b.Primitive(der.ClassUniversal, der.TagGeneralizedTime, []byte(now.UTC().Format("20060102150405Z")))
		})
		info, err := b.Bytes()
		if err != nil {
			return nil, err
		}
		return cms.SignBytes(info, []cms.Signer{{Key: id.PrivateKey, Certificate: tsa}},
			&cms.SignOptions{ContentType: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}})
	})
}

// crls parses the revocation lists of the encodings.
func crls(encoded ...[]byte) []*pkix.CRL {
	var out []*pkix.CRL
	for _, der := range encoded {
		list, err := pkix.ParseCRL(der, nil)
		if err != nil {
			panic(err)
		}
		out = append(out, list)
	}
	return out
}

func (p *pki) trust() *ades.VerifyOptions {
	return &ades.VerifyOptions{Roots: []*x509.Certificate{p.root}, CRLs: crls(p.crl)}
}

const invoice = `<?xml version="1.0"?><invoice><total Id="total">100.00</total></invoice>`

func (p *pki) sign(t testing.TB, data string, o *ades.XAdESOptions) []byte {
	out, err := ades.SignXAdES(context.Background(), []byte(data), p.signer, o)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func one(t testing.TB, data []byte, o *ades.VerifyOptions) (*ades.XAdESSignature, error) {
	res, err := ades.VerifyXAdES(data, o)
	if res == nil || len(res.Signatures) != 1 {
		t.Fatalf("no result: %v", err)
	}
	return res.Signatures[0], err
}

func (p *pki) options(level ades.Level) *ades.XAdESOptions {
	return &ades.XAdESOptions{Level: level, Timestamper: p.tsa, Validation: p.trust()}
}

func TestLevels(t *testing.T) {
	p := newPKI(t)
	for _, level := range []ades.Level{ades.LevelB, ades.LevelT, ades.LevelLT, ades.LevelLTA} {
		signed := p.sign(t, invoice, p.options(level))
		s, err := one(t, signed, p.trust())
		if err != nil {
			t.Fatalf("%v: %v", level, err)
		}
		if s.Level != level || s.Integrity != ades.Passed || s.SigningCertificate != ades.Passed ||
			s.Chain != ades.ChainTrusted || s.Revocation != ades.RevocationGood || s.SigningTime.IsZero() {
			t.Errorf("%v: %+v", level, s)
		}
		// The long-term levels carry their revocation data.
		if level >= ades.LevelLT {
			s, err = one(t, signed, &ades.VerifyOptions{Roots: []*x509.Certificate{p.root}})
			if err != nil || s.Level != level {
				t.Errorf("%v from the anchor alone: %v %v", level, s.Level, err)
			}
		}
	}
}

func xmldsigElement(t testing.TB, data []byte, id string) (xmldsig.Element, *xmldsig.Document) {
	d, err := xmldsig.Parse(data, xmldsig.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	e, ok := d.ElementByID(id)
	if !ok {
		t.Fatal("no element " + id)
	}
	return e, d
}

func TestCovers(t *testing.T) {
	p := newPKI(t)
	signed := p.sign(t, invoice, nil)
	res, err := ades.VerifyXAdES(signed, p.trust())
	if err != nil {
		t.Fatal(err)
	}
	total, _ := res.Document.ElementByID("total")
	if !res.Signatures[0].Covers(total) {
		t.Error("the total is signed")
	}
	// An element put inside the signature is not.
	moved := strings.Replace(string(signed), "</ds:Signature>", `<ds:Object><x Id="evil"/></ds:Object></ds:Signature>`, 1)
	res, err = ades.VerifyXAdES([]byte(moved), p.trust())
	if err != nil {
		t.Fatal(err)
	}
	evil, _ := res.Document.ElementByID("evil")
	if res.Signatures[0].Covers(evil) {
		t.Error("an added Object is reported as signed")
	}
}

func TestForms(t *testing.T) {
	p := newPKI(t)
	content := []byte("hello\x00world")
	for name, o := range map[string]*ades.XAdESOptions{
		"enveloping": {Form: ades.Enveloping},
		"detached":   {Form: ades.Detached, URI: "a.bin"},
		"xml":        {Form: ades.EnvelopingXML},
	} {
		data := content
		if name == "xml" {
			data = []byte(`<?xml version="1.0"?><order><id>7</id></order>`)
		}
		signed, err := ades.SignXAdES(context.Background(), data, p.signer, o)
		if err != nil {
			t.Fatal(name, err)
		}
		v := p.trust()
		v.Resolver = func(string) (xmldsig.External, error) { return xmldsig.External{Data: content}, nil }
		if _, err := one(t, signed, v); err != nil {
			t.Error(name, err)
		}
		if name != "detached" {
			continue
		}
		s, err := one(t, signed, p.trust())
		if s.Indication != ades.Indeterminate || s.SubIndication != ades.SignedDataNotFound || err == nil {
			t.Error("without the data:", s.Indication, s.SubIndication)
		}
		v.Resolver = func(string) (xmldsig.External, error) { return xmldsig.External{Data: []byte("other")}, nil }
		if _, err := one(t, signed, v); !errors.Is(err, onecrypto.ErrTampered) {
			t.Error("other data:", err)
		}
	}
}

func TestSeveralSigners(t *testing.T) {
	p, q := newPKI(t), newPKI(t)
	signed := p.sign(t, invoice, nil)
	signed, err := ades.SignXAdES(context.Background(), signed, q.signer, nil)
	if err != nil {
		t.Fatal(err)
	}
	signed, err = ades.AugmentXAdES(context.Background(), signed, ades.LevelT, &ades.AugmentOptions{Timestamper: p.tsa, Validation: *p.trust()})
	if err != nil {
		t.Fatal(err)
	}
	res, err := ades.VerifyXAdES(signed, p.trust())
	if res == nil || len(res.Signatures) != 2 {
		t.Fatal(err)
	}
	if res.Signatures[0].Indication != ades.TotalPassed || res.Signatures[1].Indication != ades.Indeterminate || err == nil {
		t.Error(res.Signatures[0].Err, res.Signatures[1].Err)
	}
	// A signature that only leaves itself out would be broken by another.
	plain, err := xmldsig.Sign([]byte(invoice), p.signer, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ades.SignXAdES(context.Background(), plain, q.signer, nil); !errors.Is(err, onecrypto.ErrUnsupported) {
		t.Error("breaking a signature:", err)
	}
}

func TestNegative(t *testing.T) {
	p := newPKI(t)
	signed := string(p.sign(t, invoice, p.options(ades.LevelT)))
	flip := func(after string) string {
		i := strings.Index(signed, after) + len(after) + 40
		c := "A"
		if signed[i] == 'A' {
			c = "B"
		}
		return signed[:i] + c + signed[i+1:]
	}
	for name, c := range map[string]struct {
		document string
		sub      ades.SubIndication
		category error
	}{
		"content":    {strings.Replace(signed, "100.00", "900.00", 1), ades.HashFailure, onecrypto.ErrTampered},
		"value":      {flip("<ds:SignatureValue>"), ades.SigCryptoFailure, onecrypto.ErrTampered},
		"time":       {strings.Replace(signed, "<xades:SigningTime>20", "<xades:SigningTime>19", 1), ades.HashFailure, onecrypto.ErrTampered},
		"properties": {strings.Replace(signed, "<ds:Object><xades:QualifyingProperties", `<ds:Object><xades:QualifyingProperties xmlns:xades="http://uri.etsi.org/01903/v1.3.2#"></xades:QualifyingProperties><xades:QualifyingProperties`, 1), ades.FormatFailure, onecrypto.ErrFormat},
	} {
		if c.document == signed {
			t.Fatal(name, "nothing changed")
		}
		s, err := one(t, []byte(c.document), p.trust())
		if s.Indication != ades.TotalFailed || s.SubIndication != c.sub || !errors.Is(err, c.category) {
			t.Error(name, s.Indication, s.SubIndication, err)
		}
		total, _ := xmldsigElement(t, []byte(signed), "total")
		if s.Covers(total) {
			t.Error(name, "covers")
		}
	}

	// A changed time-stamp proves nothing and breaks nothing.
	s, err := one(t, []byte(flip("<xades:EncapsulatedTimeStamp xmlns:xades=\"http://uri.etsi.org/01903/v1.3.2#\">")), p.trust())
	if err != nil || s.Level != ades.LevelB || s.Timestamps[0].Status != ades.Failed {
		t.Error("time-stamp:", s.Level, err)
	}

	other := newPKI(t)
	s, _ = one(t, []byte(signed), other.trust())
	if s.Indication != ades.Indeterminate || s.SubIndication != ades.NoCertificateChainFound {
		t.Error("other root:", s.SubIndication)
	}
	s, _ = one(t, []byte(signed), nil)
	if s.Indication != ades.Indeterminate || s.Chain != ades.ChainNotChecked {
		t.Error("no options:", s.SubIndication)
	}
	plain := p.sign(t, invoice, nil)
	s, _ = one(t, plain, &ades.VerifyOptions{Roots: []*x509.Certificate{p.root}})
	if s.SubIndication != ades.RevocationDataNotYetObtained || s.Revocation != ades.RevocationUnknown {
		t.Error("no revocation data:", s.SubIndication)
	}
	s, err = one(t, plain, &ades.VerifyOptions{Roots: []*x509.Certificate{p.root}, AllowUnknownRevocation: true})
	if err != nil || s.Revocation != ades.RevocationUnknown {
		t.Error("revocation not required:", err)
	}

	list, err := p.ca.Revoke(1, p.id.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	revoked := p.trust()
	revoked.CRLs = append(revoked.CRLs, list)
	revoked.AllowUnknownRevocation = true
	s, _ = one(t, plain, revoked)
	if s.SubIndication != ades.RevokedNoProof || s.Revocation != ades.RevocationRevoked {
		t.Error("revoked:", s.SubIndication)
	}

	for _, data := range []string{"", invoice, `<!DOCTYPE a><a/>`, signed[:len(signed)/2]} {
		if _, err := ades.VerifyXAdES([]byte(data), p.trust()); !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("%q: %v", data[:min(len(data), 30)], err)
		}
	}
}

func TestLevelNeverLower(t *testing.T) {
	p := newPKI(t)
	ctx := context.Background()
	anchors := &ades.VerifyOptions{Roots: []*x509.Certificate{p.root}}
	for name, o := range map[string]*ades.XAdESOptions{
		"no time-stamper":    {Level: ades.LevelT},
		"no validation":      {Level: ades.LevelLT, Timestamper: p.tsa},
		"no revocation data": {Level: ades.LevelLT, Timestamper: p.tsa, Validation: anchors},
		"failing authority": {Level: ades.LevelT, Timestamper: ades.TimestamperFunc(
			func(context.Context, crypto.Hash, []byte) ([]byte, error) { return nil, errors.New("down") })},
		"wrong digest": {Level: ades.LevelT, Timestamper: ades.TimestamperFunc(
			func(c context.Context, h crypto.Hash, _ []byte) ([]byte, error) {
				wrong := sha256.Sum256(nil)
				return p.tsa.Timestamp(c, h, wrong[:])
			})},
	} {
		if out, err := ades.SignXAdES(ctx, []byte(invoice), p.signer, o); err == nil || out != nil {
			t.Error(name, "signed", err)
		}
	}
	if _, err := ades.PrepareXAdES([]byte(invoice), p.signer, &ades.XAdESOptions{Level: ades.LevelT}); err == nil {
		t.Error("two-phase at B-T")
	}
}

func TestRenewArchive(t *testing.T) {
	p := newPKI(t)
	signed := p.sign(t, invoice, p.options(ades.LevelLTA))
	renewed, err := ades.AugmentXAdES(context.Background(), signed, ades.LevelLTA,
		&ades.AugmentOptions{Timestamper: p.tsa, Validation: *p.trust(), Renew: true})
	if err != nil {
		t.Fatal(err)
	}
	s, err := one(t, renewed, p.trust())
	if err != nil || s.Level != ades.LevelLTA || len(s.Timestamps) != 3 {
		t.Fatal(len(s.Timestamps), err)
	}
	for _, ts := range s.Timestamps {
		if ts.Status != ades.Passed {
			t.Error(ts.Kind, ts.Err)
		}
	}
	// The archive time-stamp covers the unsigned properties before it.
	cut := string(renewed)
	a, b := strings.Index(cut, "<xades:RevocationValues"), strings.Index(cut, "</xades:RevocationValues>")
	cut = cut[:a] + cut[b+len("</xades:RevocationValues>"):]
	s, _ = one(t, []byte(cut), p.trust())
	for _, ts := range s.Timestamps {
		if ts.Kind == ades.ArchiveTimestamp && ts.Status != ades.Failed {
			t.Error("archive time-stamp over removed data passed")
		}
	}
}

func FuzzVerifyXAdES(f *testing.F) {
	p := newPKI(f)
	signed := p.sign(f, invoice, p.options(ades.LevelLTA))
	f.Add(signed)
	f.Add(p.sign(f, invoice, nil))
	f.Add([]byte(invoice))
	o := p.trust()
	f.Fuzz(func(t *testing.T, data []byte) {
		res, err := ades.VerifyXAdES(data, o)
		if err == nil && (res == nil || len(res.Signatures) == 0) {
			t.Fatal("success without a signature")
		}
		if res == nil {
			return
		}
		for _, s := range res.Signatures {
			if (s.Indication == ades.TotalPassed) != (s.Err == nil) {
				t.Fatal("indication and error disagree")
			}
		}
	})
}

// An implied policy is written in the place the schema gives it, by one-call
// and two-phase signing, and read back.
func TestSignaturePolicyImplied(t *testing.T) {
	p := newPKI(t)
	options := p.options(ades.LevelB)
	options.SignaturePolicyImplied, options.ClaimedRoles = true, []string{"Clerk"}
	prepared, err := ades.PrepareXAdES([]byte(invoice), p.signer, options)
	if err != nil {
		t.Fatal(err)
	}
	twoPhase, err := prepared.Sign(p.signer.Key)
	if err != nil {
		t.Fatal(err)
	}
	for name, signed := range map[string][]byte{"one call": p.sign(t, invoice, options), "two phases": twoPhase.Bytes()} {
		s, err := one(t, signed, p.trust())
		if err != nil || !s.SignaturePolicyImplied || s.SignaturePolicyID != "" {
			t.Fatal(name, err, s.SignaturePolicyImplied, s.SignaturePolicyID)
		}
		// EN 319 132-1 annex A: the order in SignedSignatureProperties.
		last := -1
		for _, element := range []string{"<xades:SigningCertificateV2>",
			"<xades:SignaturePolicyIdentifier><xades:SignaturePolicyImplied></xades:SignaturePolicyImplied></xades:SignaturePolicyIdentifier>",
			"<xades:SignerRoleV2>"} {
			i := bytes.Index(signed, []byte(element))
			if i <= last {
				t.Fatal(name, "missing or out of order:", element)
			}
			last = i
		}
	}

	options.SignaturePolicy = &ades.SignaturePolicy{ID: "urn:oid:1.2.3", Hash: crypto.SHA256, Digest: make([]byte, 32)}
	if _, err := ades.SignXAdES(context.Background(), []byte(invoice), p.signer, options); !errors.Is(err, onecrypto.ErrFormat) {
		t.Error("both, one call:", err)
	}
	if _, err := ades.PrepareXAdES([]byte(invoice), p.signer, options); !errors.Is(err, onecrypto.ErrFormat) {
		t.Error("both, two phases:", err)
	}
}
