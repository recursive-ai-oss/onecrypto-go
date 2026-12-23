package pdf_test

// What may and may not be done to a file after it was signed, and the bounds
// on finding out.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/pdf"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onepdf"
)

func (p party) verifyUnder(file []byte, changes pdf.ChangeOptions) (*pdf.Result, error) {
	return pdf.Verify(context.Background(), file, &pdf.VerifyOptions{VerifyOptions: p.trust, ChangeOptions: changes})
}

// refused asserts that the first signature does not permit what was done, and
// that one of the changes it refuses is described by why.
func refused(t *testing.T, p party, file []byte, why string, changes ...pdf.ChangeOptions) {
	t.Helper()
	var o pdf.ChangeOptions
	if len(changes) > 0 {
		o = changes[0]
	}
	res, err := p.verifyUnder(file, o)
	if res == nil {
		t.Fatalf("%s: %v", why, err)
	}
	s := res.Signatures[0]
	if err == nil || s.Valid() || !s.DisallowedChanges || !errors.Is(s.Err, pdf.ErrModified) {
		t.Fatalf("%s: let through: %v, %+v", why, err, s.Changes)
	}
	for _, c := range s.Changes {
		if !c.Allowed && strings.Contains(c.Description, why) {
			return
		}
	}
	t.Fatalf("refused, but not because %q: %+v", why, s.Changes)
}

// accepted asserts that every signature is valid under the options, and that
// what was accepted is still listed as visible.
func accepted(t *testing.T, p party, file []byte, changes pdf.ChangeOptions) {
	t.Helper()
	res, err := p.verifyUnder(file, changes)
	if err != nil {
		if res != nil {
			for _, s := range res.Signatures {
				t.Log(s.Field, s.Err, s.Changes)
			}
		}
		t.Fatal(err)
	}
	for _, c := range res.Signatures[0].Changes {
		if c.Visible && c.Allowed {
			return
		}
	}
	t.Fatalf("no visible change is listed: %+v", res.Signatures[0].Changes)
}

// widgetStamp appends a document time-stamp whose widget has the rectangle
// box and an appearance that paints the page. It takes no key of a signer. The
// widget is a new field, or the existing one of the name given.
func widgetStamp(t *testing.T, p party, file []byte, box [4]int, existing string) []byte {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	doc, err := onepdf.OpenBytes(file, onepdf.WithEditing())
	must(err)
	set := func(d *onepdf.Dict, k string, v onepdf.Object) { must(d.Set(k, v)) }
	add := func(o onepdf.Object) onepdf.Ref {
		r, err := doc.AddObject(o)
		must(err)
		return r
	}
	rect := onepdf.NewArray(onepdf.Int(box[0]), onepdf.Int(box[1]), onepdf.Int(box[2]), onepdf.Int(box[3]))
	form := onepdf.NewDict()
	set(form, "Type", onepdf.Name("XObject"))
	set(form, "Subtype", onepdf.Name("Form"))
	set(form, "BBox", onepdf.NewArray(onepdf.Int(0), onepdf.Int(0), onepdf.Int(612), onepdf.Int(792)))
	ap := onepdf.NewDict()
	set(ap, "N", add(onepdf.NewStream(form, []byte("1 g 0 0 612 792 re f"))))
	v := onepdf.NewDict()
	set(v, "Type", onepdf.Name("DocTimeStamp"))
	set(v, "Filter", onepdf.Name("Adobe.PPKLite"))
	set(v, "SubFilter", onepdf.Name("ETSI.RFC3161"))
	set(v, "ByteRange", onepdf.NewArray(onepdf.Int(0), onepdf.Int(1000000001), onepdf.Int(1000000002), onepdf.Int(1000000003)))
	set(v, "Contents", onepdf.String(make([]byte, 8192)))
	if existing != "" {
		w := doc.Form().Find(existing).Dict()
		set(w, "V", add(v))
		set(w, "AP", ap)
	} else {
		page, err := doc.Page(0)
		must(err)
		w := onepdf.NewDict()
		set(w, "Type", onepdf.Name("Annot"))
		set(w, "Subtype", onepdf.Name("Widget"))
		set(w, "FT", onepdf.Name("Sig"))
		set(w, "T", onepdf.TextString("x"))
		set(w, "F", onepdf.Int(132))
		set(w, "Rect", rect)
		set(w, "P", page.Ref())
		// A widget of no size that has something to draw is not taken as one
		// that shows nothing.
		if box != [4]int{} {
			set(w, "AP", ap)
		}
		set(w, "V", add(v))
		ref := add(w)
		if a := page.Dict().Array("Annots"); a != nil {
			must(a.Append(ref))
		} else {
			set(page.Dict(), "Annots", onepdf.NewArray(ref))
		}
		must(doc.Catalog().Dict("AcroForm").Array("Fields").Append(ref))
	}
	var b bytes.Buffer
	must(doc.SaveIncremental(&b))
	out := b.Bytes()
	tail := out[len(file):]
	hole := []byte("<" + strings.Repeat("0", 16384) + ">")
	at := bytes.Index(tail, hole)
	placeholder := bytes.Index(tail, []byte("[0 1000000001 1000000002 1000000003]"))
	if at < 0 || placeholder < 0 {
		t.Fatal("no placeholder")
	}
	start := len(file) + at
	end := start + len(hole)
	copy(tail[placeholder:], fmt.Sprintf("[0 %-10d %-10d %-10d]", start, end, len(out)-end))
	sum := sha256.Sum256(append(bytes.Clone(out[:start]), out[end:]...))
	token, err := p.stamps.Timestamp(context.Background(), crypto.SHA256, sum[:])
	must(err)
	copy(out[start+1:], fmt.Sprintf("%X", token))
	return out
}

// twoFields is a page with an empty signature field, whose rectangle is given,
// and a text field.
func twoFields(rect string) []byte {
	return objects("",
		"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [5 0 R] /SigFlags 3 >> >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Annots [5 0 R] >>",
		stream("", pageText),
		"<< /Type /Annot /Subtype /Widget /FT /Sig /T (Second) /Rect "+rect+" /P 3 0 R >>")
}

// ETSI EN 319 142-1 and ISO 32000-2 12.8.2.2: time-stamping a file is not
// painting on it.
func TestVisibleTimestamp(t *testing.T) {
	p := newParty(t)
	signed := p.sign(t, plain(), ades.LevelB, nil)
	all := pdf.ChangeOptions{AllowFormFilling: true, AllowAnnotations: true}
	over := widgetStamp(t, p, signed, [4]int{0, 0, 612, 792}, "")
	refused(t, p, over, "a visible document time-stamp")
	refused(t, p, over, "a visible document time-stamp", all)
	// The same, of no size, shows nothing.
	if res, err := p.verifyUnder(widgetStamp(t, p, signed, [4]int{}, ""), pdf.ChangeOptions{}); err != nil || !res.AllValid() {
		t.Fatal(err)
	}
	// An empty field the signer saw may not be given one either.
	framed := p.sign(t, twoFields("[10 10 200 60]"), ades.LevelB, nil)
	refused(t, p, widgetStamp(t, p, framed, [4]int{}, "Second"), "a visible document time-stamp")
}

// A later signature of a trusted signer may show anywhere on the page, in the
// field prepared for it or not.
func TestVisibleSignaturePlace(t *testing.T) {
	p := newParty(t)
	second := func(o *pdf.SignOptions) { o.Field = "Second" }
	first := p.sign(t, twoFields("[10 10 200 60]"), ades.LevelB, nil)
	accepted(t, p, p.sign(t, first, ades.LevelB, second), pdf.ChangeOptions{})
	moved := "<< /Type /Annot /Subtype /Widget /FT /Sig /T (Second) /Rect [0 0 612 792] /P 3 0 R >>"
	grown := p.sign(t, update(first, "", map[int]string{5: moved}), ades.LevelB, second)
	if res, err := p.verifyUnder(grown, pdf.ChangeOptions{}); err == nil {
		t.Log("moved field accepted:", res.Signatures[0].Changes)
	} else {
		t.Log("moved field refused:", err)
	}
}

const widgetText = "/Type /Annot /Subtype /Widget /T (amount) /Rect [72 700 400 750]"

// fieldFile is a page with one form field, of the type and flags given.
func fieldFile(entries string) []byte {
	return objects("",
		"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [5 0 R] >> >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [5 0 R] >>",
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
		"<< "+widgetText+" "+entries+" /AP << /N 6 0 R >> >>",
		appearanceOf("Pay 100"))
}

// bodies splits a file that objects wrote back into the bodies.
func bodies(file string) []string {
	var out []string
	for _, m := range regexp.MustCompile(`(?s)\d+ 0 obj\n(.*?)\nendobj\n`).FindAllStringSubmatch(file, -1) {
		out = append(out, m[1])
	}
	return out
}

func appearanceOf(text string) string {
	return stream("/Type /XObject /Subtype /Form /BBox [0 0 328 50] /Resources << /Font << /F1 4 0 R >> >>", "BT /F1 24 Tf 0 10 Td ("+text+") Tj ET")
}

// ISO 32000-2 Table 257: filling in a form is not rewriting appearances or
// read-only values, and nothing is filled in unless the caller says so.
func TestFormChanges(t *testing.T) {
	p := newParty(t)
	fill := pdf.ChangeOptions{AllowFormFilling: true}
	widget := func(entries, ap string) string {
		return "<< " + widgetText + " " + entries + " /AP << /N " + ap + " >> >>"
	}
	// A field that was empty and showed nothing may be filled in where the
	// caller says so.
	blank := strings.Replace(string(fieldFile("/FT /Tx")), appearanceOf("Pay 100"), stream("/Type /XObject /Subtype /Form /BBox [0 0 328 50]", ""), 1)
	vacant := p.sign(t, objects("", bodies(blank)...), ades.LevelB, nil)
	filled := update(vacant, "", map[int]string{5: widget("/FT /Tx /V (7)", "90 0 R"), 90: appearanceOf("7")})
	refused(t, p, filled, "changed after signing")
	accepted(t, p, filled, fill)
	// One that was filled in keeps its value.
	text := p.sign(t, fieldFile("/FT /Tx /V (100)"), ades.LevelB, nil)
	changed := update(text, "", map[int]string{5: widget("/FT /Tx /V (10000)", "6 0 R"), 6: appearanceOf("Pay 10000")})
	refused(t, p, changed, "changed after signing")
	refused(t, p, changed, "when signed, was changed", fill)

	// The appearance alone, in place or replaced.
	painted := update(text, "", map[int]string{6: appearanceOf("Pay 10000")})
	refused(t, p, painted, "appearance of a form field")
	refused(t, p, painted, "appearance of a form field", fill)
	refused(t, p, update(text, "", map[int]string{5: widget("/FT /Tx /V (100)", "90 0 R"), 90: appearanceOf("Pay 10000")}), "without its value", fill)

	readOnly := p.sign(t, fieldFile("/FT /Tx /Ff 1 /V (100)"), ades.LevelB, nil)
	refused(t, p, update(readOnly, "", map[int]string{5: widget("/FT /Tx /Ff 1 /V (10000)", "6 0 R")}), "may not be filled", fill)
	refused(t, p, update(readOnly, "", map[int]string{6: appearanceOf("Pay 10000")}), "appearance of a form field", fill)

	button := p.sign(t, fieldFile("/FT /Btn /Ff 65536"), ades.LevelB, nil)
	refused(t, p, update(button, "", map[int]string{6: appearanceOf("Pay 10000")}), "appearance of a form field", fill)
	refused(t, p, update(button, "", map[int]string{5: widget("/FT /Btn /Ff 65536 /V /x", "90 0 R"), 90: appearanceOf("Pay 10000")}), "may not be filled", fill)

	empty := p.sign(t, fieldFile("/FT /Sig"), ades.LevelB, nil)
	refused(t, p, update(empty, "", map[int]string{6: appearanceOf("Pay 10000")}), "appearance of a form field", fill)
	refused(t, p, update(empty, "", map[int]string{5: widget("/FT /Sig", "90 0 R"), 90: appearanceOf("Pay 10000")}), "unsigned signature field", fill)

	certified := p.sign(t, fieldFile("/FT /Tx /V (100)"), ades.LevelB, func(o *pdf.SignOptions) { o.Certify = 1 })
	refused(t, p, update(certified, "", map[int]string{5: widget("/FT /Tx /V (10000)", "6 0 R")}), "may not be filled", fill)
}

// An appearance that two fields draw changes only when both may be filled.
func TestSharedAppearance(t *testing.T) {
	p := newParty(t)
	fill := pdf.ChangeOptions{AllowFormFilling: true}
	for _, order := range [][2]string{{"", "/Ff 1"}, {"/Ff 1", ""}} {
		signed := p.sign(t, objects("",
			"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R 5 0 R] >> >>",
			"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
			"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [4 0 R 5 0 R] >>",
			"<< "+widgetText+" /FT /Tx "+order[0]+" /AP 6 0 R >>",
			"<< "+widgetText+" /FT /Tx "+order[1]+" /AP 6 0 R >>",
			"<< /N 7 0 R >>",
			stream("/Type /XObject /Subtype /Form /BBox [0 0 328 50]", "")), ades.LevelB, nil)
		field := func(flags string) string { return "<< " + widgetText + " /FT /Tx " + flags + " /V (1) /AP 6 0 R >>" }
		file := update(signed, "", map[int]string{
			4: field(order[0]), 5: field(order[1]),
			7: stream("/Type /XObject /Subtype /Form /BBox [0 0 328 50]", "0 0 9 9 re f"),
		})
		refused(t, p, file, "appearance of a form field", fill)
	}
}

// ISO 32000-2 7.3.10: a reference names a generation, so an object under a new
// one is gone for whoever follows the old reference.
func TestGeneration(t *testing.T) {
	p := newParty(t)
	signed := p.sign(t, plain(), ades.LevelB, nil)
	m := regexp.MustCompile(`(?s)\n3 0 obj\s*(<<.*?)\s*endobj`).FindAllSubmatch(signed, -1)
	file := update(signed, "", map[int]string{3: string(m[len(m)-1][1])})
	file = bytes.Replace(file[len(signed):], []byte("3 0 obj"), []byte("3 1 obj"), 1)
	file = bytes.Replace(file, []byte(" 00000 n "), []byte(" 00001 n "), 1)
	res, err := p.verifyUnder(append(bytes.Clone(signed), file...), pdf.ChangeOptions{})
	if err == nil || res != nil && len(res.Signatures) > 0 && res.Signatures[0].Valid() {
		t.Fatal("a page under another generation was let through")
	}
}

// An object that the store, the metadata or the information dictionary share
// with something else is not theirs to change.
func TestSharedSwitch(t *testing.T) {
	p := newParty(t)
	for name, holder := range map[string]struct{ catalog, trailer string }{
		"store":    {"/DSS << /X 5 0 R >>", ""},
		"certs":    {"/DSS << /Certs 5 0 R >>", ""},
		"metadata": {"/Metadata 5 0 R", ""},
		"info":     {"", "/Info 5 0 R"},
		"dss":      {"/DSS 5 0 R", ""},
	} {
		t.Run(name, func(t *testing.T) {
			doc := objects(holder.trailer,
				"<< /Type /Catalog /Pages 2 0 R /OCProperties 5 0 R "+holder.catalog+" >>",
				"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
				"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Properties << /L 6 0 R >> >> >>",
				stream("", pageText),
				"<< /OCGs [6 0 R] /D << /Order [6 0 R] >> >>",
				"<< /Type /OCG /Name (l) >>")
			signed := p.sign(t, doc, ades.LevelB, func(o *pdf.SignOptions) { o.Certify = 1 })
			refused(t, p, update(signed, "", map[int]string{5: "<< /OCGs [6 0 R] /D << /Order [6 0 R] /OFF [6 0 R] >> >>"}), "")
		})
	}
}

// An annotation can cover the page: certification level 3 permits it, and the
// caller has to as well.
func TestAnnotations(t *testing.T) {
	p := newParty(t)
	certified := p.sign(t, plain(), ades.LevelB, func(o *pdf.SignOptions) { o.Certify = 3 })
	m := regexp.MustCompile(`(?s)\n3 0 obj\s*(<<.*?)\s*>>\s*endobj`).FindAllSubmatch(certified, -1)
	page := regexp.MustCompile(`/Annots\s*\[([^\]]*)\]`).ReplaceAllString(string(m[len(m)-1][1]), "/Annots [$1 90 0 R]") + " >>"
	note := "<< /Type /Annot /Subtype /Square /Rect [0 0 612 792] /IC [1 1 1] >>"
	file := update(certified, "", map[int]string{3: page, 90: note})
	refused(t, p, file, "an annotation was added")
	refused(t, p, file, "visible content", pdf.ChangeOptions{AllowAnnotations: true})
	// One that shows nothing passes with the option, and only then.
	link := "<< /Type /Annot /Subtype /Link /Rect [0 0 612 792] /Border [0 0 0] >>"
	linked := update(certified, "", map[int]string{3: page, 90: link})
	refused(t, p, linked, "a link was added")
	if res, err := p.verifyUnder(linked, pdf.ChangeOptions{AllowAnnotations: true}); err != nil || !res.AllValid() {
		t.Fatal(err)
	}
}

// pagesSharing is a file whose pages all name one array of annotations.
func pagesSharing(pages, entries int) []byte {
	var kids, annots []string
	for i := range pages {
		kids = append(kids, strconv.Itoa(4+i)+" 0 R")
	}
	for range entries {
		annots = append(annots, "0")
	}
	bodies := []string{"<< /Type /Catalog /Pages 2 0 R >>", fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), pages), "[" + strings.Join(annots, " ") + "]"}
	for range pages {
		bodies = append(bodies, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots 3 0 R >>")
	}
	return objects("", bodies...)
}

// vriSharing is an unsigned file whose validation entries all name one array.
func vriSharing(entries, length int) []byte {
	var vri, items strings.Builder
	for i := range entries {
		fmt.Fprintf(&vri, "/K%d << /Cert 3 0 R /CRL 3 0 R /OCSP 3 0 R >> ", i)
	}
	for range length {
		items.WriteString("4 0 R ")
	}
	return objects("", "<< /Type /Catalog /Pages 2 0 R /DSS << /VRI << "+vri.String()+">> >> >>",
		"<< /Type /Pages /Kids [] /Count 0 >>", "["+items.String()+"]", stream("", "x"))
}

func allocated(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

func TestSharedArraysCost(t *testing.T) {
	p := newParty(t)
	annots := pagesSharing(2000, 5000)
	signed := p.sign(t, annots, ades.LevelB, nil)
	later := update(signed, "", map[int]string{9000: "<< >>"})
	n := allocated(func() {
		if _, err := p.verifyUnder(later, pdf.ChangeOptions{}); err != nil {
			t.Fatal(err)
		}
	})
	if n > 256<<20 {
		t.Errorf("shared annotations: %d MiB", n>>20)
	}
	n = allocated(func() {
		if _, err := pdf.Verify(context.Background(), vriSharing(4096, 20000), &pdf.VerifyOptions{ChangeOptions: pdf.ChangeOptions{MaxSteps: 100000}}); !errors.Is(err, pdf.ErrNoSignatures) {
			t.Fatal(err)
		}
	})
	if n > 64<<20 {
		t.Errorf("shared validation data: %d MiB", n>>20)
	}
}

func TestBudgetAndContext(t *testing.T) {
	p := newParty(t)
	file := update(p.sign(t, plain(), ades.LevelB, nil), "", map[int]string{90: "<< >>"})
	res, err := p.verifyUnder(file, pdf.ChangeOptions{MaxSteps: 20})
	if res != nil || !errors.Is(err, onecrypto.ErrLimit) {
		t.Fatal("over the budget:", res, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res, err = pdf.Verify(ctx, file, &pdf.VerifyOptions{VerifyOptions: p.trust})
	if res != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled:", res, err)
	}
	_, err = pdf.Augment(context.Background(), file, ades.LevelLT, &pdf.AugmentOptions{Timestamper: p.stamps, Validation: p.trust, ChangeOptions: pdf.ChangeOptions{MaxSteps: 20}})
	if !errors.Is(err, onecrypto.ErrLimit) {
		t.Fatal("augment over the budget:", err)
	}
}

// Whoever can rewrite a stored state must not be able to make Complete return
// a file for other bytes than the digest names.
func TestAlteredState(t *testing.T) {
	p := newParty(t)
	signer := p.signer
	signer.Key = nil
	prepare := func(text string) (*pdf.Prepared, map[string]any) {
		file := objects("", "<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [3 0 R] /Count 1 >>", "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Note ("+text+") >>")
		prepared, err := pdf.Prepare(context.Background(), file, signer, nil)
		if err != nil {
			t.Fatal(err)
		}
		data, err := prepared.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		state := map[string]any{}
		if err := json.Unmarshal(data, &state); err != nil {
			t.Fatal(err)
		}
		return prepared, state
	}
	complete := func(name string, file []byte, state map[string]any) {
		data, err := json.Marshal(state)
		if err != nil {
			t.Fatal(err)
		}
		q, err := pdf.ParsePrepared(data, policy.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		tbs := q.ToBeSigned()
		value, err := p.signer.Key.Sign(nil, tbs.Digest, tbs.Hash)
		if err != nil {
			t.Fatal(err)
		}
		if out, err := q.Complete(file, value); out != nil || !errors.Is(err, pdf.ErrSourceChanged) {
			t.Errorf("%s: completed: %v", name, err)
		}
	}
	one, state := prepare("one")
	_, other := prepare("two")
	swapped := map[string]any{}
	for k, v := range state {
		swapped[k] = v
	}
	swapped["message"] = other["message"]
	complete("another message", one.File(), swapped)
	start, end := one.Hole()
	moved := map[string]any{}
	for k, v := range state {
		moved[k] = v
	}
	moved["hole_start"], moved["hole_end"] = start-8, end-8
	complete("moved hole", one.File(), moved)
}

// A text field filled in by an ordinary tool passes with the option, and only
// then. Ticking a box does not pass.
func TestFilledByTool(t *testing.T) {
	p := newParty(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	box := func(content string) string {
		return stream("/Type /XObject /Subtype /Form /BBox [0 0 18 18]", content)
	}
	file := objects("",
		"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [5 0 R 6 0 R] /DA (/F1 12 Tf 0 g) /DR << /Font << /F1 4 0 R >> >> >> >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [5 0 R 6 0 R] >>",
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
		"<< /Type /Annot /Subtype /Widget /FT /Tx /T (name) /P 3 0 R /Rect [72 700 300 724] >>",
		"<< /Type /Annot /Subtype /Widget /FT /Btn /T (agree) /P 3 0 R /Rect [72 660 90 678] /V /Off /AS /Off /AP << /N << /Yes 7 0 R /Off 8 0 R >> >> >>",
		box("0 0 18 18 re f"), box(""))
	signed := p.sign(t, file, ades.LevelB, nil)
	doc, err := onepdf.OpenBytes(signed, onepdf.WithEditing())
	must(err)
	must(doc.Form().Fill(map[string]any{"name": "Ada Lovelace"}))
	var out bytes.Buffer
	must(doc.SaveIncremental(&out))
	refused(t, p, out.Bytes(), "changed after signing")
	accepted(t, p, out.Bytes(), pdf.ChangeOptions{AllowFormFilling: true})
	must(doc.Form().Fill(map[string]any{"agree": true}))
	out.Reset()
	must(doc.SaveIncremental(&out))
	refused(t, p, out.Bytes(), "the value or state of the button", pdf.ChangeOptions{AllowFormFilling: true})
}
