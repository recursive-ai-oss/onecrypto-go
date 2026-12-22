package ades_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/xmldsig"
)

// A signature over something else, moved into a container, signs none of its
// files, whatever time-stamps them.
func TestASiCSignatureOfAnotherDocument(t *testing.T) {
	p := newPKI(t)
	ctx := context.Background()
	a := newContainer(t, twoFiles)
	if err := a.Timestamp(ctx, nil, &ades.AugmentOptions{Timestamper: p.tsa}); err != nil {
		t.Fatal(err)
	}
	setFile(a, "META-INF/signatures009.xml", p.sign(t, invoice, nil))
	if err := a.SignXAdES(ctx, nil, p.signer, nil); err != nil {
		t.Fatal(err)
	}
	o := p.trust()
	o.AllowUncoveredFiles = true
	res, err := verifyContainer(t, a, o)
	if !errors.Is(err, onecrypto.ErrFormat) || res.Indication != ades.TotalFailed || !slices.Contains(res.Findings, ades.FindingNoDataObject) {
		t.Fatal(err, res.Indication, res.Findings)
	}
	for _, s := range res.Signatures {
		if s.Kind != ades.EvidenceXAdES {
			continue
		}
		moved := s.File == "META-INF/signatures009.xml"
		if x := s.XAdES[0]; moved != (x.Indication == ades.TotalFailed) || moved != (x.Error != nil) || moved != (s.Indication == ades.TotalFailed) {
			t.Error(s.File, x.Indication, x.Error)
		}
	}
}

// A XAdES reference covers its data file as it is or canonicalized, and not
// through a transform that turns it into something else.
func TestASiCXAdESTransforms(t *testing.T) {
	p := newPKI(t)
	for _, c := range []struct {
		name, data string
		transforms []string
		covers     bool
	}{
		{"inclusive", "<a><b>1</b></a>", []string{xmldsig.C14N10}, true},
		{"1.1 with comments", "<a><!--c--></a>", []string{xmldsig.C14N11WithComments}, true},
		{"exclusive, twice", "<a/>", []string{xmldsig.ExclusiveC14N, xmldsig.ExclusiveC14N}, true},
		{"base64", "aGVsbG8=", []string{xmldsig.Base64}, false},
	} {
		files := []ades.ASiCFile{{Name: "data.xml", Data: []byte(c.data)}}
		a := newContainer(t, files)
		a.Type = ades.ASiCExtended
		var transforms []xmldsig.Transform
		for _, algorithm := range c.transforms {
			transforms = append(transforms, xmldsig.Transform{Algorithm: algorithm})
		}
		o := p.options(ades.LevelB)
		o.Validation = nil
		o.Form = ades.Enveloped
		o.References = []xmldsig.SignReference{{URI: "data.xml", Transforms: transforms}}
		o.Resolver = func(string) (xmldsig.External, error) {
			return xmldsig.External{Data: []byte(c.data)}, nil
		}
		root := []byte(`<asic:XAdESSignatures xmlns:asic="http://uri.etsi.org/02918/v1.2.1#"></asic:XAdESSignatures>`)
		signed, err := ades.SignXAdES(context.Background(), root, p.signer, o)
		if err != nil {
			t.Fatal(c.name, err)
		}
		setFile(a, "META-INF/signatures001.xml", signed)
		res, err := verifyContainer(t, a, p.trust())
		if c.covers {
			if err != nil || !slices.Equal(res.Signatures[0].Covered, []string{"data.xml"}) {
				t.Error(c.name, err)
			}
		} else if !errors.Is(err, onecrypto.ErrFormat) || !slices.Contains(res.Findings, ades.FindingNoDataObject) {
			t.Error(c.name, err, res.Findings)
		}
	}
}

// Beside signatures, a time-stamp does not stand in for one.
func TestASiCFileOnlyTimestamped(t *testing.T) {
	p := newPKI(t)
	ctx := context.Background()
	stamp := &ades.AugmentOptions{Timestamper: p.tsa}
	a := newContainer(t, twoFiles)
	if err := a.SignCAdES(ctx, []string{"a.txt"}, p.cms(), nil); err != nil {
		t.Fatal(err)
	}
	if err := a.Timestamp(ctx, []string{"docs/b.txt"}, stamp); err != nil {
		t.Fatal(err)
	}
	res, err := verifyContainer(t, a, p.trust())
	if !errors.Is(err, onecrypto.ErrPolicy) || res.Indication != ades.Indeterminate || len(res.Uncovered) != 0 ||
		!slices.Equal(res.TimestampOnly, []string{"docs/b.txt"}) || !slices.Contains(res.Findings, ades.FindingTimestampOnly) {
		t.Fatal(err, res.Indication, res.Uncovered, res.TimestampOnly)
	}
	for name, allow := range map[string]func(*ades.VerifyOptions){
		"time-stamp only": func(o *ades.VerifyOptions) { o.AllowTimestampOnlyFiles = true },
		"uncovered":       func(o *ades.VerifyOptions) { o.AllowUncoveredFiles = true },
	} {
		o := p.trust()
		allow(o)
		if res, err := verifyContainer(t, a, o); err != nil || len(res.TimestampOnly) != 1 {
			t.Error(name, err, res.TimestampOnly)
		}
	}

}

// A container of time-stamps alone is what stripping the signatures leaves.
func TestASiCOnlyTimestamps(t *testing.T) {
	p := newPKI(t)
	a := newContainer(t, twoFiles)
	if err := a.Timestamp(context.Background(), nil, &ades.AugmentOptions{Timestamper: p.tsa}); err != nil {
		t.Fatal(err)
	}
	for name, allow := range map[string]func(*ades.VerifyOptions){
		"default":   func(*ades.VerifyOptions) {},
		"uncovered": func(o *ades.VerifyOptions) { o.AllowUncoveredFiles = true },
	} {
		o := p.trust()
		allow(o)
		res, err := verifyContainer(t, a, o)
		if !errors.Is(err, ades.ErrNoSignatures) || res.Indication != ades.Indeterminate || len(res.TimestampOnly) != 2 ||
			res.Signatures[0].Indication != ades.TotalPassed {
			t.Error(name, err, res.Indication, res.TimestampOnly)
		}
	}
	o := p.trust()
	o.AllowTimestampOnlyFiles = true
	if res, err := verifyContainer(t, a, o); err != nil || len(res.TimestampOnly) != 2 {
		t.Error("allowed:", err, res.TimestampOnly)
	}

	// A time-stamp that fails is reported as that, too.
	setFile(a, "a.txt", []byte("changed"))
	res, err := verifyContainer(t, a, p.trust())
	if !errors.Is(err, ades.ErrNoSignatures) || !errors.Is(err, onecrypto.ErrTampered) || res.Indication != ades.TotalFailed {
		t.Error("changed:", err, res.Indication)
	}
}

// Naming a time-stamp in an archive manifest does not excuse it from being
// checked against what it is over.
func TestASiCArchiveManifestNamingAFailedTimestamp(t *testing.T) {
	p := newPKI(t)
	ctx := context.Background()
	for _, c := range []struct {
		files   []ades.ASiCFile
		changed string
		token   string
	}{
		{twoFiles, "docs/b.txt", "META-INF/timestamp001.tst"},
		{twoFiles[:1], "a.txt", "META-INF/timestamp.tst"},
	} {
		a := newContainer(t, c.files)
		if err := a.Timestamp(ctx, []string{c.changed}, &ades.AugmentOptions{Timestamper: p.tsa}); err != nil {
			t.Fatal(err)
		}
		setFile(a, c.changed, []byte("changed"))
		m, err := ades.NewASiCManifest(c.token, "application/vnd.etsi.timestamp-token",
			[]ades.ASiCFile{{Name: c.token, Data: []byte("x")}}, 0, "")
		if err != nil {
			t.Fatal(err)
		}
		setFile(a, "META-INF/ASiCArchiveManifest.xml", m)
		o := p.trust()
		o.AllowUncoveredFiles = true
		res, err := verifyContainer(t, a, o)
		if !errors.Is(err, onecrypto.ErrTampered) || res.Indication != ades.TotalFailed || len(res.Signatures) != 1 {
			t.Error(c.token, err, res.Indication, len(res.Signatures))
		}
	}
}

func TestASiCAugmentChangedFile(t *testing.T) {
	p := newPKI(t)
	ctx := context.Background()
	a := newContainer(t, twoFiles)
	if err := a.SignCAdES(ctx, nil, p.cms(), nil); err != nil {
		t.Fatal(err)
	}
	setFile(a, "a.txt", []byte("changed"))
	before, _ := a.File("META-INF/signature001.p7s")
	err := a.Augment(ctx, ades.LevelLT, &ades.AugmentOptions{Timestamper: p.tsa, Validation: *p.trust()})
	after, _ := a.File("META-INF/signature001.p7s")
	if !errors.Is(err, onecrypto.ErrTampered) || !bytes.Equal(before, after) {
		t.Error(err)
	}
}

// Each name a manifest lists is looked up without going through all entries.
func TestASiCManifestLookups(t *testing.T) {
	var missing strings.Builder
	for i := range 4090 {
		fmt.Fprintf(&missing, `<a:DataObjectReference URI="g%07d"><d:DigestMethod Algorithm="x"/><d:DigestValue>AAAA</d:DigestValue></a:DataObjectReference>`, i)
	}
	name := func(i int) string {
		if i == 0 {
			return "META-INF/ASiCArchiveManifest.xml"
		}
		return fmt.Sprintf("META-INF/ASiCArchiveManifest%03d.xml", i)
	}
	took := func(entries int) time.Duration {
		var out bytes.Buffer
		w := zip.NewWriter(&out)
		add := func(name string, data []byte) {
			f, err := w.Create(name)
			if err != nil {
				t.Fatal(err)
			}
			f.Write(data)
		}
		for i := range entries {
			add(fmt.Sprintf("f%07d", i), nil)
		}
		add("f", nil)
		for i := range 16 {
			m := `<a:ASiCManifest xmlns:a="http://uri.etsi.org/02918/v1.2.1#" xmlns:d="http://www.w3.org/2000/09/xmldsig#"><a:SigReference URI="f"/>` + missing.String()
			if i < 15 {
				m += fmt.Sprintf(`<a:DataObjectReference URI="%s" Rootfile="true"><d:DigestMethod Algorithm="x"/><d:DigestValue>AAAA</d:DigestValue></a:DataObjectReference>`, name(i+1))
			}
			add(name(i), []byte(m+`</a:ASiCManifest>`))
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		res, err := ades.VerifyASiC(out.Bytes(), nil)
		if res == nil || len(res.ArchiveTimestamps) != 16 {
			t.Fatal(err)
		}
		return time.Since(start)
	}
	// The same manifests in a container of a few entries are the measure.
	few, many := took(1), took(9900)
	if many > 3*few+time.Second {
		t.Error("with few entries", few, "with many", many)
	}
}

// What each signature file hashes of the content counts against the budget.
func TestASiCContentBudget(t *testing.T) {
	p := newPKI(t)
	a := newContainer(t, []ades.ASiCFile{{Name: "a.bin", Data: make([]byte, 1<<20)}})
	if err := a.SignCAdES(context.Background(), nil, p.cms(), nil); err != nil {
		t.Fatal(err)
	}
	signature, _ := a.File("META-INF/signature.p7s")
	for i := range 3 {
		setFile(a, fmt.Sprintf("META-INF/signature%d.p7s", i), signature)
	}
	data, err := a.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	o := p.trust()
	o.Container.Ratio = 1 << 20
	o.Limits.MaxDigested = 3 << 20
	if _, err := ades.VerifyASiC(data, o); !errors.Is(err, onecrypto.ErrLimit) {
		t.Error(err)
	}
}

func TestPAdESOnlyDocumentTimestamp(t *testing.T) {
	p := newPKI(t)
	stamp, _ := documentTimestamp(t, p, "nobody signed this")
	res, err := ades.VerifyPAdES([]ades.PDFSignature{stamp}, ades.PDFStore{}, p.trust())
	if !errors.Is(err, ades.ErrNoSignatures) || res == nil || len(res.Signatures) != 1 || res.Signatures[0].Indication != ades.TotalPassed {
		t.Error(err, res)
	}
}

func TestPAdESRevocationArchivalNotRead(t *testing.T) {
	p := newPKI(t)
	for _, with := range []bool{false, true} {
		signer := p.cms()
		if with {
			signer.SignedAttributes = []cms.Attribute{{Type: asn1.ObjectIdentifier{1, 2, 840, 113583, 1, 1, 8}, Values: [][]byte{{0x30, 0}}}}
		}
		contents, err := ades.SignPAdES(context.Background(), strings.NewReader(pdfRevision), signer, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := ades.VerifyPAdES([]ades.PDFSignature{pdfSignature(contents, []byte(pdfRevision))}, ades.PDFStore{}, p.trust())
		if err != nil || slices.Contains(res.Signatures[0].Findings, ades.FindingRevocationArchivalNotRead) != with {
			t.Error(with, err, res.Signatures[0].Findings)
		}
	}
}
