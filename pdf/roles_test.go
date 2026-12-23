package pdf_test

// Content that reaches a page through an object that was not yet what it
// becomes, and what the options must not let in.

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/pdf"
)

// lastBody returns the body of the newest object of the number.
func lastBody(file []byte, number string) string {
	m := regexp.MustCompile(`(?s)\n`+number+` 0 obj\s*(.*?)\s*endobj`).FindAllSubmatch(file, -1)
	return string(m[len(m)-1][1])
}

// entry adds entries to the dictionary that body is.
func entry(body, entries string) string {
	return body[:strings.LastIndex(body, ">>")] + entries + " >>"
}

const cover = "<< /Type /Annot /Subtype /FreeText /Rect [0 0 612 792] /DA (/F1 12 Tf 0 g) /Contents (Pay 999) >>"

// ISO 32000-2 7.3.10 and 12.5.2: a list of annotations that was not there is
// not there, whatever object the page is made to name for it.
func TestSuppliedList(t *testing.T) {
	p := newParty(t)
	pages := objects("/Info 6 0 R",
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 5 0 R >>",
		stream("", pageText),
		"<< /Title (Invoice) >>")
	for _, level := range []int{0, 1, 2, 3} {
		signed := p.sign(t, pages, ades.LevelB, func(o *pdf.SignOptions) { o.Certify = level })
		page := lastBody(signed, "4")
		for _, number := range []string{"90", "6"} {
			first := update(signed, "/Info 6 0 R", map[int]string{4: entry(page, "/Annots "+number+" 0 R")})
			refused(t, p, first, "not a list")
			list := map[int]string{91: cover}
			if number == "90" {
				list[90] = "[91 0 R]"
			} else {
				list[6] = "[91 0 R]"
			}
			both := update(first, "/Info 6 0 R", list)
			refused(t, p, both, "an annotation")
			refused(t, p, both, "an annotation", pdf.ChangeOptions{AllowAnnotations: true, AllowFormFilling: true})
		}
	}
}

// A field that had a value, of whatever type, was not empty.
func TestFilledValueTypes(t *testing.T) {
	p := newParty(t)
	fill := pdf.ChangeOptions{AllowFormFilling: true}
	for _, value := range []string{"/V /", "/V []", "/V /Off", "/V 0"} {
		file := strings.Replace(string(fieldFile("/FT /Tx "+value)), appearanceOf("Pay 100"), stream("/Type /XObject /Subtype /Form /BBox [0 0 328 50]", ""), 1)
		signed := p.sign(t, objects("", bodies(file)...), ades.LevelB, nil)
		filled := update(signed, "", map[int]string{5: "<< " + widgetText + " /FT /Tx /V (7) /AP << /N 90 0 R >> >>", 90: appearanceOf("7")})
		refused(t, p, filled, "a field that had a value", fill)
	}
}

// Only a widget is filled in, not an annotation that the form also lists; and a
// button is not filled in without the option for unchecked content.
func TestFilledKinds(t *testing.T) {
	p := newParty(t)
	fill := pdf.ChangeOptions{AllowFormFilling: true}
	for kind, why := range map[string]string{"/Subtype /Widget /FT /Btn": "check box or radio button", "/Subtype /FreeText /FT /Tx": "may not be filled"} {
		field := func(more, ap string) string {
			return "<< /Type /Annot " + kind + " /T (amount) /Rect [72 700 400 750] " + more + " /AP << /N " + ap + " >> >>"
		}
		signed := p.sign(t, objects("",
			"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R] >> >>",
			"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
			"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [4 0 R] >>",
			field("", "5 0 R"),
			stream("/Type /XObject /Subtype /Form /BBox [0 0 328 50]", "")), ades.LevelB, nil)
		file := update(signed, "", map[int]string{4: field("/V /Yes", "90 0 R"), 90: appearanceOf("Pay 999")})
		refused(t, p, file, why, fill)
	}
}

// An empty signature field that the signer saw is not taken off the page by
// whoever writes something into it.
func TestHiddenSignatureField(t *testing.T) {
	p := newParty(t)
	signed := p.sign(t, twoFields("[10 10 200 60] /AP << /N 4 0 R >>"), ades.LevelB, nil)
	hidden := "<< /Type /Annot /Subtype /Widget /FT /Sig /T (Second) /Rect [0 0 0 0] /P 3 0 R /AP << /N 4 0 R >> /V 90 0 R >>"
	res, _ := p.verifyUnder(update(signed, "", map[int]string{5: hidden, 90: "<< /Type /Sig /ByteRange [0 0 0 0] >>"}), pdf.ChangeOptions{})
	if res == nil {
		t.Fatal("no result")
	}
	for _, s := range res.Signatures {
		if s.Field == "Signature1" && (s.Valid() || !s.DisallowedChanges) {
			t.Fatal("let through:", s.Changes)
		}
	}
}

// ISO 32000-2 12.7.4.2: fields of one full name are one field, whatever kind
// the signed one is.
func TestNameOfAnyField(t *testing.T) {
	p := newParty(t)
	signed := p.sign(t, fieldFile("/FT /Tx /V (100)"), ades.LevelB, nil)
	catalog := lastBody(signed, "1")
	at := strings.Index(catalog, "/Fields [")
	at += strings.IndexByte(catalog[at:], ']')
	catalog = catalog[:at] + " 90 0 R" + catalog[at:]
	widget := "<< /Type /Annot /Subtype /Widget /FT /Sig /T (amount) /Rect [0 0 0 0] /P 3 0 R >>"
	refused(t, p, update(signed, "", map[int]string{1: catalog, 90: widget}), "the name of")
}

// With annotations allowed, only those that show nothing pass.
func TestShownAnnotations(t *testing.T) {
	p := newParty(t)
	allow := pdf.ChangeOptions{AllowAnnotations: true}
	certified := p.sign(t, plain(), ades.LevelB, func(o *pdf.SignOptions) { o.Certify = 3 })
	page := lastBody(certified, "3")
	page = regexp.MustCompile(`/Annots\s*\[([^\]]*)\]`).ReplaceAllString(page, "/Annots [$1 90 0 R]")
	add := func(annotation string) []byte {
		return update(certified, "", map[int]string{3: page, 90: annotation, 91: appearanceOf("Pay 999")})
	}
	const link = "<< /Type /Annot /Subtype /Link /Rect [0 0 612 792] "
	for _, shown := range []string{
		cover,
		link + ">>",
		link + "/Border [0 0 1] >>",
		link + "/Border [0 0 0] /BS << /W 2 >> >>",
		link + "/Border [0 0 0] /AP << /N 91 0 R >> >>",
		"<< /Type /Annot /Subtype /Text /Rect [72 720 72 720] /Contents (Pay 999) >>",
	} {
		refused(t, p, add(shown), "that shows something was added", allow)
	}
	for _, hidden := range []string{link + "/Border [0 0 0] >>", link + "/BS << /W 0 >> >>"} {
		if res, err := p.verifyUnder(add(hidden), allow); err != nil || !res.AllValid() {
			t.Fatal(hidden, err)
		}
	}
	// One that was there may not start to show.
	linked := p.sign(t, add(link+"/Border [0 0 0] >>"), ades.LevelB, nil)
	changed := update(linked, "", map[int]string{90: link + "/Border [0 0 9] /C [0 0 0] >>"})
	res, _ := p.verifyUnder(changed, allow)
	if res == nil || res.AllValid() || !bytes.Contains([]byte(describeChanges(res)), []byte("that shows something changed")) {
		t.Fatal(describeChanges(res))
	}
}

func describeChanges(r *pdf.Result) string {
	var out []string
	if r != nil {
		for _, s := range r.Signatures {
			for _, c := range s.Changes {
				if !c.Allowed {
					out = append(out, c.Description)
				}
			}
		}
	}
	return strings.Join(out, "; ")
}

// routes is a file whose entries through which a page or the form gets content
// lead to nothing, to the wrong kind of object, or to what may be filled in.
func routes() []byte {
	return objects("/Info 9 0 R",
		"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [8 0 R] >> /Metadata 10 0 R /DSS << /Certs 11 0 R >> >>",
		"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 /Resources 5 0 R >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents [6 0 R 40 0 R] /Annots [8 0 R] >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 41 0 R >>",
		"<< /XObject << /X1 42 0 R /X2 7 0 R >> /Properties 43 0 R >>",
		stream("", "/X1 Do /X2 Do"),
		"null",
		"<< "+widgetText+" /FT /Tx /AP << /N 44 0 R >> >>",
		"<< /Title (Invoice) >>",
		stream("/Type /Metadata /Subtype /XML", "<x/>"),
		"[]")
}

// ISO 32000-2 7.3.9 and 7.3.10: what leads to nothing shows nothing, and
// giving it something afterwards changes what is shown.
func TestRoutes(t *testing.T) {
	p := newParty(t)
	both := pdf.ChangeOptions{AllowAnnotations: true, AllowFormFilling: true}
	text := stream("", "BT /F1 24 Tf 0 0 Td (Pay 999) Tj ET")
	for _, level := range []int{0, 1, 2, 3} {
		signed := p.sign(t, routes(), ades.LevelB, func(o *pdf.SignOptions) { o.Certify = level })
		if res, err := p.verifyUnder(signed, both); err != nil {
			t.Fatal(level, err, res)
		}
		page, other, pages := lastBody(signed, "3"), lastBody(signed, "4"), lastBody(signed, "2")
		catalog := lastBody(signed, "1")
		with := func(body, key, value string) string {
			at := strings.Index(body, "/"+key)
			if at < 0 {
				return entry(body, "/"+key+" "+value)
			}
			return body[:at] + "/" + key + " " + value + " /Old" + body[at+1:]
		}
		for name, updates := range map[string][]map[int]string{
			"a missing content stream":  {{40: text}},
			"a missing page content":    {{41: text}},
			"a missing resource":        {{42: appearanceOf("Pay 999")}},
			"a null resource":           {{7: appearanceOf("Pay 999")}},
			"missing properties":        {{43: "<< >>"}},
			"a missing appearance":      {{44: appearanceOf("Pay 999")}},
			"contents moved, then made": {{4: with(other, "Contents", "90 0 R")}, {90: text}},
			"contents the info":         {{4: with(other, "Contents", "9 0 R")}, {9: text}},
			"resources the info":        {{4: with(other, "Resources", "9 0 R")}, {9: "<< /XObject << >> >>"}},
			"parent":                    {{4: with(other, "Parent", "90 0 R")}, {90: with(pages, "Rotate", "90")}},
			"inherited rotation":        {{2: with(pages, "Rotate", "90")}},
			"a box of the page":         {{4: with(other, "CropBox", "90 0 R")}, {90: "[0 0 10 10]"}},
			"kids":                      {{2: with(pages, "Kids", "90 0 R")}, {90: "[3 0 R]"}},
			"the form":                  {{1: with(catalog, "AcroForm", "90 0 R")}, {90: "<< /Fields [8 0 R] /NeedAppearances true >>"}},
			"the form, the info":        {{1: with(catalog, "AcroForm", "9 0 R")}, {9: "<< /Fields [8 0 R] /XFA (x) >>"}},
			"the fields":                {{1: with(catalog, "AcroForm", "<< /Fields 90 0 R >>")}, {90: "[8 0 R]"}},
			"optional content":          {{1: entry(catalog, "/OCProperties 90 0 R")}, {90: "<< /OCGs [] >>"}},
			"a name tree":               {{1: entry(catalog, "/Names 90 0 R")}, {90: "<< >>"}},
			"the metadata as contents":  {{4: with(other, "Contents", "10 0 R")}, {10: text}},
			"the store as annotations":  {{3: with(page, "Annots", "11 0 R")}, {11: "[90 0 R]", 90: cover}},
		} {
			file := signed
			for _, u := range updates {
				file = update(file, "/Info 9 0 R", u)
			}
			res, err := p.verifyUnder(file, both)
			// Without a result, or without a signature left, it is an error.
			if res == nil || len(res.Signatures) == 0 {
				if err == nil {
					t.Error(level, name, "no signature and no error")
				}
				continue
			}
			if err == nil || res.Signatures[0].Valid() || describeChanges(res) == "" {
				t.Error(level, name, "let through", res.Signatures[0].Changes)
			}
		}
	}
}

// An object taken away and its number used again is not the object the signed
// revision names.
func TestFreedNumber(t *testing.T) {
	p := newParty(t)
	both := pdf.ChangeOptions{AllowAnnotations: true, AllowFormFilling: true}
	signed := p.sign(t, routes(), ades.LevelB, nil)
	free := append(bytes.Clone(signed), []byte("\nxref\n11 1\n0000000000 00001 f \ntrailer\n<< /Size 100 /Root 1 0 R /Info 9 0 R /Prev ")...)
	m := regexp.MustCompile(`startxref\s+(\d+)`).FindAllSubmatch(signed, -1)
	free = append(free, m[len(m)-1][1]...)
	free = append(free, []byte(" >>\nstartxref\n"+strconv.Itoa(len(signed)+1)+"\n%%EOF\n")...)
	if res, err := p.verifyUnder(update(free, "/Info 9 0 R", map[int]string{11: cover}), both); res != nil && err == nil {
		t.Fatal("let through", res.Signatures[0].Changes)
	}
}
