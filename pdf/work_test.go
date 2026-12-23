package pdf_test

// Bounds on reading the security store, and what may not be filled in or
// supplied where its use cannot be told from one dictionary.

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/ascii85"
	"errors"
	"fmt"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/pdf"
)

// deflated compresses megabytes of zeros.
func deflated(megabytes int) string {
	var z bytes.Buffer
	w, _ := zlib.NewWriterLevel(&z, 9)
	for range megabytes {
		w.Write(make([]byte, 1<<20))
	}
	w.Close()
	return z.String()
}

// storeNaming is a file whose security store names count objects, each a
// reference to one stream.
func storeNaming(dictionary, data string, count int) []byte {
	var refs []string
	bodies := []string{"<< /Type /Catalog /Pages 2 0 R /DSS 4 0 R >>", "<< /Type /Pages /Kids [] /Count 0 >>", stream(dictionary, data), ""}
	for i := range count {
		refs = append(refs, fmt.Sprintf("%d 0 R", 5+i))
		bodies = append(bodies, "3 0 R")
	}
	bodies[3] = "<< /Certs [" + strings.Join(refs, " ") + "] >>"
	return objects("", bodies...)
}

// A small file may not make one stream be decoded over and over: not when it
// fails, and not when it succeeds with little or nothing to show for it.
func TestStoreDecodeCost(t *testing.T) {
	for name, file := range map[string][]byte{
		"fails": storeNaming("/Filter /FlateDecode", deflated(65), 64),
		// Zeros are white space to ASCIIHexDecode, so nothing comes out.
		"empty after two filters": storeNaming("/Filter [/FlateDecode /ASCIIHexDecode]", deflated(60), 512),
		"large":                   storeNaming("/Filter /FlateDecode", deflated(60), 512),
	} {
		var err error
		n := allocated(func() { _, err = pdf.Verify(context.Background(), file, nil) })
		if n > 3<<30 || !errors.Is(err, pdf.ErrNoSignatures) && !errors.Is(err, onecrypto.ErrLimit) {
			t.Errorf("%s: %d KB file, %d MB allocated, %v", name, len(file)>>10, n>>20, err)
		}
	}
}

// What is over the bounds of the store is reported as not read.
func TestStoreOverBounds(t *testing.T) {
	p := newParty(t)
	var vri strings.Builder
	for i := range 4097 {
		fmt.Fprintf(&vri, "/K%d << >> ", i)
	}
	file := objects("", "<< /Type /Catalog /Pages 2 0 R /DSS << /VRI << "+vri.String()+">> >> >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>", "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>")
	res, err := p.verifyUnder(p.sign(t, file, ades.LevelB, nil), pdf.ChangeOptions{})
	if res == nil || res.Store.Certificates != 1 || res.Store.CRLs != 1 || res.Store.OCSPResponses != 1 {
		t.Fatal(res, err)
	}
}

// ISO 32000-2 12.7.4.1: a field inherits the value of its parent, so filling
// the parent fills it.
func TestReadOnlyChildKeepsItsValue(t *testing.T) {
	p := newParty(t)
	fill := pdf.ChangeOptions{AllowFormFilling: true}
	form := func(child, more string) []byte {
		return p.sign(t, objects("",
			"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R] >> >>",
			"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
			"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [5 0 R] >>",
			"<< /T (order) /FT /Tx "+more+" >>",
			"<< /Type /Annot /Subtype /Widget /Parent 4 0 R "+child+" /Rect [72 700 400 750] >>"), ades.LevelB, nil)
	}
	filled := func(signed []byte, more string) []byte {
		return update(signed, "", map[int]string{4: "<< /T (order) /FT /Tx " + more + " /V (999) >>"})
	}
	const kids = "/Kids [5 0 R]"
	for _, child := range []string{"/T (total) /Ff 1", "/Ff 1", "/T (total) /FT /Btn"} {
		refused(t, p, filled(form(child, kids), kids), "may not be filled", fill)
	}
	// A widget that only names its parent inherits from it all the same.
	refused(t, p, filled(form("/T (total) /Ff 1", ""), ""), "may not be filled", fill)
	// So does one two parents down, and parents that go round in circles end.
	deep := func(mid string) []byte {
		return p.sign(t, objects("",
			"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R] >> >>",
			"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
			"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [5 0 R] >>",
			"<< /T (order) /FT /Tx >>",
			"<< /Type /Annot /Subtype /Widget /Parent 6 0 R /T (total) /Ff 1 /Rect [72 700 400 750] >>",
			mid), ades.LevelB, nil)
	}
	refused(t, p, filled(deep("<< /T (mid) /Parent 4 0 R >>"), ""), "may not be filled", fill)
	if res, err := p.verifyUnder(filled(deep("<< /T (mid) /Parent 5 0 R >>"), ""), fill); err != nil {
		t.Fatal("circle:", err, describeChanges(res))
	}
	// A widget listed without the field above it has that field's value and
	// flags all the same, and is not filled in.
	for _, parent := range []string{"/V (100)", "/Ff 1"} {
		orphan := p.sign(t, objects("",
			"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [5 0 R] >> >>",
			"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
			"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [5 0 R] >>",
			"<< /T (total) /FT /Tx "+parent+" /Kids [5 0 R] >>",
			"<< /Type /Annot /Subtype /Widget /FT /Tx /Parent 4 0 R /Rect [72 700 400 750] >>"), ades.LevelB, nil)
		shown := update(orphan, "", map[int]string{
			5:  "<< /Type /Annot /Subtype /Widget /FT /Tx /Parent 4 0 R /Rect [72 700 400 750] /V (999) /AP << /N 90 0 R >> >>",
			90: appearanceOf("999"),
		})
		refused(t, p, shown, "may not be filled", fill)
		refused(t, p, shown, "a form field")
	}
	// A lock that names the child.
	locked := p.sign(t, objects("",
		"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R 6 0 R] /SigFlags 3 >> >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [5 0 R 6 0 R] >>",
		"<< /T (order) /FT /Tx /Kids [5 0 R] >>",
		"<< /Type /Annot /Subtype /Widget /Parent 4 0 R /T (total) /Rect [72 700 400 750] >>",
		"<< /Type /Annot /Subtype /Widget /FT /Sig /T (Lock) /Rect [0 0 0 0] /P 3 0 R /Lock << /Type /SigFieldLock /Action /Include /Fields [(order.total)] >> >>"),
		ades.LevelB, func(o *pdf.SignOptions) { o.Field = "Lock" })
	file := update(locked, "", map[int]string{4: "<< /T (order) /FT /Tx /Kids [5 0 R] /V (999) >>"})
	refused(t, p, file, "may not be filled", fill)
	// A child that may be filled, or that has a value of its own, does not
	// stand in the way.
	for _, child := range []string{"/T (total)", "/T (total) /Ff 1 /V (1)"} {
		if res, err := p.verifyUnder(filled(form(child, kids), kids), fill); err != nil {
			t.Fatal(child, err, describeChanges(res))
		}
	}
}

// ISO 32000-2 7.8.3 and 9.6.4: where the use of a name cannot be followed, or
// is made by what the default resources hold, the name is not supplied later.
func TestUnfollowedNames(t *testing.T) {
	p := newParty(t)
	const bbox = "/Type /XObject /Subtype /Form /BBox [0 0 328 50]"
	for name, c := range map[string]struct{ appearance, dr, extra, last string }{
		"a Type 3 glyph": {
			stream(bbox+" /Resources << /Font << /T3 7 0 R >> >>", "BT /T3 24 Tf (a) Tj ET"),
			"",
			"<< /Type /Font /Subtype /Type3 /FontBBox [0 0 1 1] /FontMatrix [1 0 0 1 0 0] /CharProcs << /a 8 0 R >> /Encoding << /Differences [97 /a] >> /FirstChar 97 /LastChar 97 /Widths [1] >>",
			// A glyph is a plain stream.
			stream("", "BT /F9 24 Tf (100) Tj ET"),
		},
		"a form of the default resources": {
			stream(bbox, "/X1 Do"),
			"/XObject << /X1 7 0 R >>",
			stream(bbox, "BT /F9 24 Tf (100) Tj ET"),
			"<< >>",
		},
		"a reference to a reference": {
			stream(bbox+" /Resources << /XObject << /X1 7 0 R >> >>", "/X1 Do"),
			"",
			"8 0 R",
			stream(bbox, "BT /F9 24 Tf (100) Tj ET"),
		},
	} {
		form := "<< /Fields [4 0 R] /DR << " + c.dr
		signed := p.sign(t, objects("",
			"<< /Type /Catalog /Pages 2 0 R /AcroForm "+form+" >> >> >>",
			"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
			"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [4 0 R] >>",
			"<< "+widgetText+" /FT /Tx /V (100) /AP << /N 5 0 R >> >>",
			c.appearance,
			"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
			c.extra,
			c.last), ades.LevelB, nil)
		catalog := lastBody(signed, "1")
		at := strings.Index(catalog, "/DR")
		if at < 0 {
			t.Fatal(catalog)
		}
		at += strings.Index(catalog[at:], "<<") + 2
		later := update(signed, "", map[int]string{1: catalog[:at] + " /Font << /F9 6 0 R >> " + catalog[at:]})
		res, err := p.verifyUnder(later, pdf.ChangeOptions{})
		if res == nil || err == nil || !strings.Contains(describeChanges(res), "default resources") {
			t.Error(name, "let through", err, describeChanges(res))
		}
	}
}

// ascii85Flate encodes content for [/ASCII85Decode /FlateDecode].
func ascii85Flate(content string) string {
	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	w.Write([]byte(content))
	w.Close()
	out := make([]byte, ascii85.MaxEncodedLen(z.Len()))
	return string(out[:ascii85.Encode(out, z.Bytes())]) + "~>"
}

// ISO 32000-2 7.4: streams with two filters are ordinary, and many small ones
// stay well within the work one call may do.
func TestManyTwoFilterStreams(t *testing.T) {
	p := newParty(t)
	const n, filters = 40, "/Filter [/ASCII85Decode /FlateDecode]"
	var refs []string
	for i := range n {
		refs = append(refs, fmt.Sprintf("%d 0 R", 6+2*i))
	}
	list := strings.Join(refs, " ")
	bodies := []string{
		"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [" + list + "] /DR << /Font << /Helv 5 0 R >> >> >> >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [" + list + "] >>",
		"<< >>",
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
	}
	for i := range n {
		bodies = append(bodies,
			fmt.Sprintf("<< /Type /Annot /Subtype /Widget /FT /Tx /T (f%d) /V (x) /Rect [0 %d 100 %d] /AP << /N %d 0 R >> >>", i, i*15, i*15+12, 7+2*i),
			stream(filters+" /Type /XObject /Subtype /Form /BBox [0 0 100 12] /Resources << /Font << /F1 5 0 R >> >>",
				ascii85Flate("BT /F1 12 Tf 0 2 Td (x) Tj ET")))
	}
	signed := p.sign(t, objects("", bodies...), ades.LevelB, nil)
	catalog := lastBody(signed, "1")
	at := strings.Index(catalog, "/DR")
	if at < 0 {
		t.Fatal(catalog)
	}
	at += strings.Index(catalog[at:], "/Font")
	at += strings.Index(catalog[at:], "<<") + 2
	later := update(signed, "", map[int]string{1: catalog[:at] + " /F9 5 0 R " + catalog[at:]})
	if res, err := p.verifyUnder(later, pdf.ChangeOptions{}); err != nil || !res.AllValid() {
		t.Error("form:", err)
	}

	refs = refs[:0]
	bodies = []string{"", "<< /Type /Pages /Kids [3 0 R] /Count 1 >>", "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>"}
	for i := range n {
		refs = append(refs, fmt.Sprintf("%d 0 R", 4+i))
		bodies = append(bodies, stream(filters, ascii85Flate("not a certificate")))
	}
	bodies[0] = "<< /Type /Catalog /Pages 2 0 R /DSS << /Certs [" + strings.Join(refs, " ") + "] >> >>"
	if res, err := p.verifyUnder(p.sign(t, objects("", bodies...), ades.LevelB, nil), pdf.ChangeOptions{}); res == nil || errors.Is(err, onecrypto.ErrLimit) {
		t.Error("store:", err)
	}
}
