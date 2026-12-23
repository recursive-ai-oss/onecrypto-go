package pdf_test

// The option that accepts visible changes whose looks cannot be checked: what
// it lets through, and what stays refused with it.

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/pdf"
	"recursiveai.org/go/onepdf/sign"
)

var (
	everything = pdf.ChangeOptions{AllowFormFilling: true, AllowAnnotations: true, AllowUncheckedVisibleContent: true}
	wanted     = pdf.ChangeOptions{AllowFormFilling: true, AllowAnnotations: true}
	looksOnly  = pdf.ChangeOptions{AllowUncheckedVisibleContent: true}
)

// unchecked asserts that the change is accepted with the option for its kind
// and the option for unchecked content, refused with either alone, and listed
// as unchecked every time.
func unchecked(t *testing.T, p party, file []byte, kind pdf.ChangeOptions) {
	t.Helper()
	both := kind
	both.AllowUncheckedVisibleContent = true
	for _, o := range []pdf.ChangeOptions{{}, kind, looksOnly, both, everything} {
		accept := o == both || o == everything
		res, err := p.verifyUnder(file, o)
		if res == nil {
			t.Fatal(err)
		}
		s := res.Signatures[0]
		if (err == nil) != accept || s.Valid() != accept || s.DisallowedChanges == accept {
			t.Fatalf("%+v: %v, %+v", o, err, s.Changes)
		}
		if !slices.ContainsFunc(s.Changes, func(c pdf.Change) bool { return c.Unchecked && c.Visible && c.Allowed == accept }) {
			t.Fatalf("%+v: no unchecked change listed: %+v", o, s.Changes)
		}
		if accept && slices.ContainsFunc(s.Changes, func(c pdf.Change) bool { return !c.Allowed }) {
			t.Fatalf("%+v: valid with a change not allowed: %+v", o, s.Changes)
		}
	}
}

// never asserts that no option accepts what was done.
func never(t *testing.T, p party, file []byte) {
	t.Helper()
	res, err := p.verifyUnder(file, everything)
	if res == nil {
		t.Fatal(err)
	}
	if s := res.Signatures[0]; err == nil || s.Valid() || !s.DisallowedChanges {
		t.Fatalf("let through: %v, %+v", err, s.Changes)
	}
}

const box = "/Type /XObject /Subtype /Form /BBox [0 0 18 18]"

// checkBox is a page with one check box, object 5, that is not ticked.
func checkBox(flags string) []byte {
	return objects("",
		"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [5 0 R] >> >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [5 0 R] >>",
		"<< >>",
		"<< /Type /Annot /Subtype /Widget /FT /Btn /T (agree) /Rect [72 700 90 718] "+flags+" /V /Off /AS /Off /AP << /N << /Yes 6 0 R /Off 7 0 R >> >> >>",
		stream(box, "0 0 18 18 re f"),
		stream(box, ""))
}

func tick(signed []byte, value string) []byte {
	body := lastBody(signed, "5")
	body = strings.Replace(body, "/V /Off", "/V "+value, 1)
	body = strings.Replace(body, "/AS /Off", "/AS "+value, 1)
	return update(signed, "", map[int]string{5: body})
}

func TestUncheckedButton(t *testing.T) {
	p := newParty(t)
	signed := p.sign(t, checkBox(""), ades.LevelB, nil)
	unchecked(t, p, tick(signed, "/Yes"), pdf.ChangeOptions{AllowFormFilling: true})

	// What stays refused.
	body := lastBody(signed, "5")
	never(t, p, update(signed, "", map[int]string{5: strings.Replace(body, "/AS /Off", "/AS /Yes", 1)}))
	never(t, p, update(signed, "", map[int]string{5: strings.Replace(body, "/V /Off /AS /Off", "/AS /Yes", 1)}))
	never(t, p, tick(signed, "(Yes)"))
	never(t, p, update(tick(signed, "/Yes"), "", map[int]string{3: strings.Replace(lastBody(signed, "3"), "/MediaBox [0 0 612 792]", "/MediaBox [0 0 612 500]", 1)}))
	for _, flags := range []string{"/Ff 1", "/Ff 65536"} {
		never(t, p, tick(p.sign(t, checkBox(flags), ades.LevelB, nil), "/Yes"))
	}
	never(t, p, tick(p.sign(t, checkBox(""), ades.LevelB, func(o *pdf.SignOptions) { o.Certify = 1 }), "/Yes"))
	locked := p.sign(t, checkBox(""), ades.LevelB, func(o *pdf.SignOptions) {
		o.Lock = &sign.FieldLock{Action: sign.LockAll}
	})
	never(t, p, tick(locked, "/Yes"))
}

// radios is a page with a group of two radio buttons: the field, object 4, and
// its widgets, 5 and 6.
func radios(second string) []byte {
	widget := func(state, flags string) string {
		return "<< /Type /Annot /Subtype /Widget /Parent 4 0 R /Rect [72 700 90 718] " + flags + " /AS /Off /AP << /N << /" + state + " 7 0 R /Off 8 0 R >> >> >>"
	}
	return objects("",
		"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R] >> >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [5 0 R 6 0 R] >>",
		"<< /FT /Btn /Ff 32768 /T (choice) /V /Off /Kids [5 0 R 6 0 R] >>",
		widget("a", ""),
		widget("b", second),
		stream(box, "0 0 18 18 re f"),
		stream(box, ""))
}

func TestUncheckedRadio(t *testing.T) {
	p := newParty(t)
	choose := func(signed []byte) []byte {
		return update(signed, "", map[int]string{
			4: strings.Replace(lastBody(signed, "4"), "/V /Off", "/V /b", 1),
			6: strings.Replace(lastBody(signed, "6"), "/AS /Off", "/AS /b", 1),
		})
	}
	signed := p.sign(t, radios(""), ades.LevelB, nil)
	unchecked(t, p, choose(signed), pdf.ChangeOptions{AllowFormFilling: true})
	// A widget turned on without the group's value changing.
	never(t, p, update(signed, "", map[int]string{6: strings.Replace(lastBody(signed, "6"), "/AS /Off", "/AS /b", 1)}))
	never(t, p, choose(p.sign(t, radios("/Ff 32769"), ades.LevelB, nil)))
}

func TestUncheckedValue(t *testing.T) {
	p := newParty(t)
	widget := func(entries, ap string) string {
		return "<< " + widgetText + " " + entries + " /AP << /N " + ap + " >> >>"
	}
	fill := pdf.ChangeOptions{AllowFormFilling: true}
	for _, kind := range []string{"/FT /Tx", "/FT /Ch /Opt [(100) (10000)]"} {
		signed := p.sign(t, fieldFile(kind+" /V (100)"), ades.LevelB, nil)
		// The comparison of the PDF library takes no appearance rewritten in
		// place.
		never(t, p, update(signed, "", map[int]string{5: widget(kind+" /V (10000)", "6 0 R"), 6: appearanceOf("Pay 10000")}))
		unchecked(t, p, update(signed, "", map[int]string{5: widget(kind+" /V (10000)", "90 0 R"), 90: appearanceOf("Pay 10000")}), fill)
		// The value taken away, of another type, or not changed at all.
		never(t, p, update(signed, "", map[int]string{5: widget(kind, "90 0 R"), 90: appearanceOf("Pay 10000")}))
		never(t, p, update(signed, "", map[int]string{5: widget(kind+" /V 10000", "90 0 R"), 90: appearanceOf("Pay 10000")}))
		never(t, p, update(signed, "", map[int]string{5: widget(kind+" /V 91 0 R", "90 0 R"), 90: appearanceOf("Pay 10000")}))
		never(t, p, update(signed, "", map[int]string{6: appearanceOf("Pay 10000")}))
		never(t, p, update(signed, "", map[int]string{5: widget(kind+" /V (100)", "90 0 R"), 90: appearanceOf("Pay 10000")}))
		never(t, p, update(signed, "", map[int]string{5: widget(kind+" /V (10000) /Ff 1", "90 0 R"), 90: appearanceOf("Pay 10000")}))
	}
	for _, entries := range []string{"/FT /Tx /Ff 1 /V (100)", "/FT /Sig"} {
		signed := p.sign(t, fieldFile(entries), ades.LevelB, nil)
		never(t, p, update(signed, "", map[int]string{5: widget(entries+" /M (D:2026)", "90 0 R"), 90: appearanceOf("Pay 10000")}))
	}
}

func TestUncheckedNote(t *testing.T) {
	p := newParty(t)
	annots := regexp.MustCompile(`/Annots\s*\[([^\]]*)\]`)
	// adding appends the annotations, objects 90 and up, to the page.
	adding := func(signed []byte, annotations ...string) []byte {
		changed := map[int]string{99: appearanceOf("Pay 999")}
		refs := ""
		for i, a := range annotations {
			changed[90+i] = a
			refs += " 9" + string(rune('0'+i)) + " 0 R"
		}
		changed[3] = annots.ReplaceAllString(lastBody(signed, "3"), "/Annots [$1"+refs+"]")
		return update(signed, "", changed)
	}
	const (
		rect      = "/Type /Annot /Rect [72 700 300 720] "
		note      = "<< " + rect + "/Subtype /Text /Contents (Pay 999) /Popup 91 0 R >>"
		popup     = "<< " + rect + "/Subtype /Popup /Parent 90 0 R >>"
		highlight = "<< " + rect + "/Subtype /Highlight /QuadPoints [72 720 300 720 72 700 300 700] /AP << /N 99 0 R >> >>"
	)
	annotate := pdf.ChangeOptions{AllowAnnotations: true}
	certified := p.sign(t, plain(), ades.LevelB, func(o *pdf.SignOptions) { o.Certify = 3 })
	unchecked(t, p, adding(certified, note, popup), annotate)
	unchecked(t, p, adding(certified, highlight), annotate)
	for _, refusedKind := range []string{
		"<< " + rect + "/Subtype /FileAttachment >>",
		"<< " + rect + "/Subtype /Redact >>",
		"<< " + rect + "/Subtype /Link /Border [0 0 1] >>",
		"<< " + rect + "/Subtype /Text /A << /S /URI /URI (http://example.org/) >> >>",
	} {
		never(t, p, adding(certified, refusedKind))
	}

	// Without a certification text markup can be accepted, and no more.
	approved := p.sign(t, plain(), ades.LevelB, nil)
	unchecked(t, p, adding(approved, highlight), annotate)
	never(t, p, adding(approved, note, popup))

	// A change that cannot be listed is not accepted.
	many := map[int]string{99: appearanceOf("Pay 999")}
	refs := ""
	for i := range 300 {
		many[100+i] = highlight
		refs += " " + strconv.Itoa(100+i) + " 0 R"
	}
	many[3] = annots.ReplaceAllString(lastBody(certified, "3"), "/Annots [$1"+refs+"]")
	never(t, p, update(certified, "", many))

	for _, level := range []int{1, 2} {
		never(t, p, adding(p.sign(t, plain(), ades.LevelB, func(o *pdf.SignOptions) { o.Certify = level }), highlight))
	}

	// A note that was there is not rewritten or taken away.
	noted := p.sign(t, adding(certified, highlight), ades.LevelB, nil)
	for _, file := range [][]byte{
		update(noted, "", map[int]string{90: strings.Replace(highlight, "300 720]", "600 790]", 1)}),
		update(noted, "", map[int]string{3: strings.Replace(lastBody(noted, "3"), " 90 0 R", "", 1)}),
	} {
		// The second signature saw the note.
		res, err := p.verifyUnder(file, everything)
		if res == nil || err == nil || len(res.Signatures) != 2 || !res.Signatures[1].DisallowedChanges {
			t.Fatalf("let through: %v", err)
		}
	}
}
