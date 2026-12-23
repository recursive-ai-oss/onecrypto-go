package ades_test

import (
	"context"
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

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
		if x := s.XAdES[0]; moved != (x.Indication == ades.TotalFailed) || moved != (x.Err != nil) || moved != (s.Indication == ades.TotalFailed) {
			t.Error(s.File, x.Indication, x.Err)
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
	if !errors.Is(err, onecrypto.ErrPolicy) || res.Indication != ades.Indeterminate || !slices.Equal(res.Uncovered, []string{"docs/b.txt"}) ||
		!slices.Contains(res.Findings, ades.FindingUncovered) || !slices.Equal(res.TimestampOnly, []string{"docs/b.txt"}) || !slices.Contains(res.Findings, ades.FindingTimestampOnly) {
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
			res.Signatures[0].Indication != ades.TotalPassed || !slices.Contains(res.Findings, ades.FindingNoSignature) {
			t.Error(name, err, res.Indication, res.TimestampOnly)
		}
	}
	o := p.trust()
	o.AllowTimestampOnlyFiles = true
	// Accepted on purpose, the result still says that nobody signed.
	if res, err := verifyContainer(t, a, o); err != nil || len(res.TimestampOnly) != 2 || !slices.Contains(res.Findings, ades.FindingNoSignature) {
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

// signOver adds a CAdES signature over a manifest that lists the given entries.
func (p *pki) signOver(t *testing.T, a *ades.ASiC, listed ...ades.ASiCFile) {
	const name = "META-INF/signature900.p7s"
	manifest, err := ades.NewASiCManifest(name, "application/pkcs7-signature", listed, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	setFile(a, "META-INF/ASiCManifest900.xml", manifest)
	setFile(a, name, p.cadesSign(t, string(manifest), &ades.CAdESOptions{Detached: true}))
}

// A CAdES signature over a manifest that names no data file is no signature of
// the container, alone or beside one that is, and whatever is allowed.
func TestASiCCAdESSigningNoDataFile(t *testing.T) {
	p := newPKI(t)
	mimetype := ades.ASiCFile{Name: "mimetype", Data: []byte("application/vnd.etsi.asic-e+zip")}
	for _, signedBeside := range []bool{false, true} {
		for _, allow := range []bool{false, true} {
			a := newContainer(t, twoFiles)
			if signedBeside {
				if err := a.SignCAdES(context.Background(), nil, p.cms(), nil); err != nil {
					t.Fatal(err)
				}
			}
			p.signOver(t, a, mimetype)
			o := p.trust()
			o.AllowUncoveredFiles = allow
			res, err := verifyContainer(t, a, o)
			if !errors.Is(err, onecrypto.ErrFormat) || res.Indication != ades.TotalFailed || !slices.Contains(res.Findings, ades.FindingNoDataObject) {
				t.Fatal(signedBeside, allow, err, res.Indication, res.Findings)
			}
			for _, s := range res.Signatures {
				if s.File == "META-INF/signature900.p7s" && (s.Indication != ades.TotalFailed || s.CAdES[0].Indication != ades.TotalFailed || s.CAdES[0].Err == nil || len(s.Covered) != 0) {
					t.Error(signedBeside, allow, s.Indication, s.CAdES[0].Indication, s.Covered)
				}
			}
		}
	}
}

// Signatures that sign only themselves, beside a time-stamp over the data file
// or with no data file at all, do not make a container valid.
func TestASiCSignatureSigningOnlyItself(t *testing.T) {
	p := newPKI(t)
	own := p.sign(t, `<asic:XAdESSignatures xmlns:asic="http://uri.etsi.org/02918/v1.2.1#"></asic:XAdESSignatures>`, nil)
	stamped := newContainer(t, twoFiles[:1])
	stamped.Type = ades.ASiCExtended
	setFile(stamped, "META-INF/signatures.xml", own)
	if err := stamped.Timestamp(context.Background(), nil, &ades.AugmentOptions{Timestamper: p.tsa}); err != nil {
		t.Fatal(err)
	}
	bare := &ades.ASiC{Type: ades.ASiCExtended, Files: []ades.ASiCFile{{Name: "META-INF/signatures.xml", Data: own}}}
	for _, a := range []*ades.ASiC{stamped, bare} {
		o := p.trust()
		o.AllowUncoveredFiles, o.AllowTimestampOnlyFiles = true, true
		res, err := verifyContainer(t, a, o)
		if err == nil || res.Indication != ades.TotalFailed || !slices.Contains(res.Findings, ades.FindingNoDataObject) {
			t.Error(err, res.Indication, res.Findings)
		}
	}
}

// A signature that did not pass covers nothing: the file under it alone is
// listed, and the error still says first what is wrong with the signature.
func TestASiCRefusedSignatureCoversNothing(t *testing.T) {
	p, other := newPKI(t), newPKI(t)
	ctx := context.Background()
	for kind, sign := range map[string]func(*ades.ASiC, *pki, []string) error{
		"CAdES": func(a *ades.ASiC, by *pki, names []string) error {
			return a.SignCAdES(ctx, names, by.cms(), by.cadesOptions(ades.LevelB))
		},
		"XAdES": func(a *ades.ASiC, by *pki, names []string) error {
			return a.SignXAdES(ctx, names, by.signer, nil)
		},
	} {
		a := newContainer(t, twoFiles)
		if err := sign(a, p, []string{"a.txt"}); err != nil {
			t.Fatal(kind, err)
		}
		if err := sign(a, other, []string{"docs/b.txt"}); err != nil {
			t.Fatal(kind, err)
		}
		for _, allow := range []bool{false, true} {
			o := p.trust()
			o.AllowUncoveredFiles = allow
			res, err := verifyContainer(t, a, o)
			if err == nil || !strings.Contains(err.Error(), string(ades.NoCertificateChainFound)) || res.Indication != ades.Indeterminate ||
				!slices.Equal(res.Uncovered, []string{"docs/b.txt"}) || !slices.Contains(res.Findings, ades.FindingUncovered) {
				t.Error(kind, allow, err, res.Indication, res.Uncovered)
			}
		}
		// Nothing is covered by the only signature of a container that cannot
		// be judged.
		res, err := verifyContainer(t, a, &ades.VerifyOptions{})
		if err == nil || !strings.Contains(err.Error(), "no trust anchors") || len(res.Uncovered) != 2 {
			t.Error(kind, "no roots:", err, res.Uncovered)
		}
	}
}
