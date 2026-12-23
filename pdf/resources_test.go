package pdf_test

// The form's default resources (ISO 32000-2 Table 224, DR): what a viewer
// draws with where a signed field or appearance does not say.

import (
	"bytes"
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/pdf"
)

const helvetica = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"

// drForm is a page with one field, under a form dictionary with the entries
// given.
func drForm(form, field string) []byte {
	return objects("",
		"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [5 0 R] "+form+" >> >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Annots [5 0 R] >>",
		stream("", "0 0 1 1 re f"),
		"<< /Type /Annot /Subtype /Widget /Rect [72 600 400 640] /P 3 0 R /F 4 "+field+" >>",
		helvetica)
}

// reform rewrites the catalog of a signed drForm with other form entries,
// keeping the fields the signature added.
func reform(signed []byte, form string, more map[int]string) []byte {
	at := bytes.LastIndex(signed, []byte("/Fields"))
	fields := signed[at:]
	fields = fields[:bytes.IndexByte(fields, ']')+1]
	// The rest of the catalog, after the form, stays as the signature left it.
	rest := signed[bytes.LastIndex(signed, []byte("/Extensions")):]
	rest = rest[:bytes.Index(rest, []byte("endobj"))]
	rest = bytes.TrimRight(rest, "\r\n ")
	changed := map[int]string{1: "<< /Type /Catalog /Pages 2 0 R /AcroForm << " + string(fields) + " /SigFlags 3 " + form + " >> " + string(rest)}
	for n, body := range more {
		changed[n] = body
	}
	return update(signed, "", changed)
}

const amount = "/FT /Tx /T (amount) /V (100) /DA (/Helv 24 Tf 0 g)"

func TestDefaultResources(t *testing.T) {
	p := newParty(t)
	font := func(extra string) string {
		return "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica " + extra + " >>"
	}
	dr := func(entries string) string { return "/DR << " + entries + " >>" }
	helv := dr("/Font << /Helv " + font("") + " >>")
	signature := "/FT /Sig /T (empty) /DA (/Helv 24 Tf 0 g)"
	bare := stream("/Type /XObject /Subtype /Form /BBox [0 0 328 40]", "BT /F7 24 Tf (100) Tj ET")
	nested := "/Type /XObject /Subtype /Form /BBox [0 0 328 40]"
	const why = "default resources"
	cases := []struct {
		name, form, field string
		new               string
		more              map[int]string
		ok                bool
		// bare leaves the field as written, without the appearance that is
		// otherwise added to it.
		bare bool
	}{
		// What the signed revision has stays as it was.
		{name: "differences", form: helv, field: amount, new: dr("/Font << /Helv " + font("/Encoding << /Differences [48 /space] >>") + " >>")},
		{name: "widths", form: helv, field: amount, new: dr("/Font << /Helv " + font("/FirstChar 48 /LastChar 49 /Widths [0 0]") + " >>")},
		{name: "entry removed", form: helv, field: amount, new: dr("/Font << >>")},
		{name: "category removed", form: helv, field: amount, new: dr("")},
		{name: "resources removed", form: helv, field: amount, new: ""},
		{name: "category of another kind", form: dr("/ProcSet [/PDF] /Font << >>"), field: signature, new: dr("/ProcSet [/PDF /Text] /Font << >>")},
		{name: "made a reference", form: helv, field: amount, new: dr("/Font << /Helv 90 0 R >>"), more: map[int]string{90: font("")}},
		{name: "category made a reference", form: helv, field: amount, new: "/DR << /Font 90 0 R >>", more: map[int]string{90: "<< /Helv " + font("") + " >>"}},
		{name: "made direct", form: dr("/Font << /Helv 6 0 R >>"), field: amount, new: helv},
		{name: "same under another number", form: dr("/Font << /Helv 6 0 R >>"), field: amount, new: dr("/Font << /Helv 90 0 R >>"), more: map[int]string{90: helvetica}, ok: true},
		{name: "other under another number", form: dr("/Font << /Helv 6 0 R >>"), field: amount, new: dr("/Font << /Helv 90 0 R >>"), more: map[int]string{90: font("/Encoding /MacRomanEncoding")}},

		// New names.
		{name: "unused name", form: helv, field: amount, new: dr("/Font << /Helv " + font("") + " /F9 " + font("") + " >>"), ok: true},
		{name: "unused category", form: helv, field: amount, new: dr("/Font << /Helv " + font("") + " >> /XObject << /X9 6 0 R >>"), ok: true},
		{name: "named by a default appearance", form: "", field: amount, new: helv},
		{name: "named by the form's default appearance", form: "/DA (/F9 0 Tf 0 g) " + helv, field: "/FT /Sig /T (empty)", new: "/DA (/F9 0 Tf 0 g) " + dr("/Font << /Helv "+font("")+" /F9 "+font("")+" >>"), ok: true},
		{name: "named by the form's default appearance for text", form: "/DA (/F9 0 Tf 0 g) " + helv, field: amount, new: "/DA (/F9 0 Tf 0 g) " + dr("/Font << /Helv "+font("")+" /F9 "+font("")+" >>")},
		{name: "named by a signature field only", form: "", field: signature, new: helv, ok: true},
		{name: "used by an appearance without resources", form: helv, field: "/FT /Tx /T (amount) /V (100) /AP << /N 7 0 R >>", new: dr("/Font << /Helv " + font("") + " /F7 " + font("") + " >>")},
		{name: "used by a nested form without resources", form: helv, field: "/FT /Tx /T (amount) /V (100) /AP << /N 8 0 R >>", new: dr("/Font << /Helv " + font("") + " /F7 " + font("") + " >>")},
		{name: "defined by the appearance itself", form: "", field: "/FT /Tx /T (amount) /V (100) /AP << /N 9 0 R >>", new: dr("/Font << /F7 " + font("") + " >>"), ok: true},
		{name: "default colour space", form: helv, field: amount, new: dr("/Font << /Helv " + font("") + " >> /ColorSpace << /DefaultGray /DeviceRGB >>")},
		{name: "text encoding", form: helv, field: amount, new: dr("/Font << /Helv " + font("") + " >> /Encoding << /PDFDocEncoding << /Differences [48 /space] >> >>")},
		{name: "font a viewer falls back to", form: "", field: "/FT /Tx /T (amount) /V (100)", new: helv, bare: true},
		{name: "font of a box without appearance", form: helv, field: "/FT /Btn /T (box) /V /Yes /DA (/Helv 0 Tf 0 g)", new: dr("/Font << /Helv " + font("") + " /ZaDb " + font("") + " >>"), bare: true},

		// Where the viewer may draw a field itself, no new name can be told
		// apart from one it takes.
		{name: "unused name beside a box without appearance", form: helv, field: amount, new: dr("/Font << /Helv " + font("") + " /F9 " + font("") + " >>"), bare: true},
		{name: "unused name beside a signature box without appearance", form: helv, field: signature, new: dr("/Font << /Helv " + font("") + " /F9 " + font("") + " >>"), bare: true, ok: true},
		{name: "new category beside a box without appearance", form: helv, field: amount, new: dr("/Font << /Helv " + font("") + " >> /ProcSet [/PDF]"), bare: true},
		{name: "first resources beside a box without appearance", form: "", field: amount, new: dr(""), bare: true},
		{name: "first resources, every field drawn", form: "", field: amount, new: dr(""), ok: true},
		{name: "need appearances, signature fields only", form: "/NeedAppearances true " + helv, field: signature, new: "/NeedAppearances true " + dr("/Font << /Helv "+font("")+" /F9 "+font("")+" >>"), ok: true},
		{name: "unused name where appearances are to be made", form: helv + " /NeedAppearances true", field: amount, new: dr("/Font << /Helv "+font("")+" /F9 "+font("")+" >>") + " /NeedAppearances true"},
		{name: "unused name, state not drawn", form: helv, field: "/FT /Btn /T (box) /V /Yes /AS /Yes /AP << /N << /Off 9 0 R >> >>", new: dr("/Font << /Helv " + font("") + " /F9 " + font("") + " >>")},
		{name: "unused name, no state for off", form: helv, field: "/FT /Btn /T (box) /V /Off /AS /Off /AP << /N << /Yes 9 0 R >> >>", new: dr("/Font << /Helv " + font("") + " /F9 " + font("") + " >>"), ok: true},

		// The other things a viewer draws such a field from.
		{name: "default appearance", form: helv + " /DA (/Helv 9 Tf 0 g)", field: amount, new: helv + " /DA (/Helv 2 Tf 1 g)"},
		{name: "quadding", form: helv, field: amount, new: helv + " /Q 2"},
		{name: "need appearances", form: helv, field: amount, new: helv + " /NeedAppearances true"},
		{name: "length", form: helv, field: amount, new: helv, more: map[int]string{5: "<< /Type /Annot /Subtype /Widget /Rect [72 600 400 640] /P 3 0 R /F 4 " + amount + " /AP << /N 9 0 R >> /MaxLen 1 >>"}},
		{name: "flags", form: helv, field: amount, new: helv, more: map[int]string{5: "<< /Type /Annot /Subtype /Widget /Rect [72 600 400 640] /P 3 0 R /F 4 " + amount + " /AP << /N 9 0 R >> /Ff 8192 >>"}},
		{name: "page resources", form: helv, field: amount, new: helv, more: map[int]string{3: "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Annots [5 0 R] /Resources << /Font << /Helv " + helvetica + " >> >> >>"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			field := c.field
			if !c.bare && !strings.Contains(field, "/AP") {
				field += " /AP << /N 9 0 R >>"
			}
			file := drForm(c.form, field)
			parts := bodies(string(file))
			parts = append(parts, bare,
				stream(nested+" /Resources << /XObject << /In 7 0 R >> >>", "/In Do"),
				stream(nested+" /Resources << /Font << /F7 6 0 R >> >>", "BT /F7 24 Tf (100) Tj ET"))
			// Objects 7 to 9 are there to be drawn by the field.
			signed := p.sign(t, objects("", parts...), ades.LevelB, nil)
			later := reform(signed, c.new, c.more)
			res, err := p.verifyUnder(later, pdf.ChangeOptions{})
			if c.ok {
				if err != nil || !res.AllValid() {
					if res != nil {
						t.Log(res.Signatures[0].Changes)
					}
					t.Fatal(err)
				}
				return
			}
			if res == nil || err == nil || res.Signatures[0].Valid() || !errors.Is(res.Signatures[0].Err, pdf.ErrModified) {
				t.Fatal("let through:", err)
			}
			if c.more[5] == "" && c.more[3] == "" && !strings.Contains(c.new, "/Q ") && !strings.Contains(c.new, "Need") && !strings.Contains(c.new, "2 Tf") {
				refused(t, p, later, why)
			}
		})
	}
}

// Adding resources is part of adding a signature, which level 1 forbids.
func TestDefaultResourcesCertified(t *testing.T) {
	p := newParty(t)
	signed := p.sign(t, plain(), ades.LevelB, func(o *pdf.SignOptions) { o.Certify = 1 })
	at := bytes.LastIndex(signed, []byte("/AcroForm"))
	if at < 0 {
		t.Fatal("no form")
	}
	later := reform(signed, "/DR << /Font << /F9 "+helvetica+" >> >>", nil)
	refused(t, p, later, "default resources")
}

// A field with the name of a signed one is one field with it to a viewer.
func TestSameName(t *testing.T) {
	p := newParty(t)
	signed := p.sign(t, plain(), ades.LevelB, nil)
	catalog := string(signed[bytes.LastIndex(signed, []byte("\n1 0 obj"))+len("\n1 0 obj"):])
	catalog = strings.TrimSpace(catalog[:strings.Index(catalog, "endobj")])
	// The new widget joins the fields.
	at := strings.Index(catalog, "/Fields [")
	at += strings.IndexByte(catalog[at:], ']')
	catalog = catalog[:at] + " 90 0 R" + catalog[at:]
	widget := "<< /Type /Annot /Subtype /Widget /FT /Sig /T (Signature1) /Rect [0 0 0 0] /P 3 0 R >>"
	named := update(signed, "", map[int]string{1: catalog, 90: widget})
	refused(t, p, named, "the name of a signed one")
}

// manySignatures is a file of the number of objects given, signed several
// times and then changed.
func manySignatures(t *testing.T, p party, extra, signatures int) []byte {
	t.Helper()
	parts := []string{"<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [3 0 R] /Count 1 >>", "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>"}
	for range extra {
		parts = append(parts, "<< >>")
	}
	file := objects("", parts...)
	for range signatures {
		file = p.sign(t, file, ades.LevelB, nil)
	}
	return update(file, "", map[int]string{extra + 1000: "<< >>"})
}

// Every signed revision is parsed, so many signatures over many objects are
// more work than one call does.
func TestManyRevisions(t *testing.T) {
	p := newParty(t)
	file := manySignatures(t, p, 200000, 16)

	res, err := pdf.Verify(context.Background(), file, &pdf.VerifyOptions{VerifyOptions: p.trust})
	if res != nil || !errors.Is(err, onecrypto.ErrLimit) {
		t.Fatal("over the budget:", err)
	}

	// Listing opens each revision too, and keeps none.
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	fields, err := pdf.SignatureFields(context.Background(), file, nil)
	if err != nil || len(fields) != 16 {
		t.Fatal(len(fields), err)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	if held := int64(after.HeapAlloc) - int64(before.HeapAlloc); held > 64<<20 {
		t.Errorf("the fields hold %d MiB", held>>20)
	}
	runtime.KeepAlive(fields)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := pdf.SignatureFields(ctx, file, nil); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled:", err)
	}
}

// An ordinary file with several signatures is far from the limit.
func TestSeveralSignatures(t *testing.T) {
	p := newParty(t)
	file := manySignatures(t, p, 10000, 10)
	res, err := p.verifyUnder(file, pdf.ChangeOptions{MaxSteps: 1 << 24})
	if err != nil || !res.AllValid() {
		t.Fatal(err)
	}
}
