package pdf_test

// Bounds on reading the security store, and what may not be filled in or
// supplied where its use cannot be told from one dictionary.

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/ascii85"
	"encoding/binary"
	"errors"
	"fmt"
	"regexp"
	"strconv"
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
	for _, child := range []string{"/T (total) /Ff 1", "/Ff 1", "/T (total) /Ff 1 /V (1)", "/T (total) /FT /Btn"} {
		refused(t, p, filled(form(child, kids), kids), "may not be filled", fill)
	}
	// A widget that only names its parent inherits from it all the same.
	refused(t, p, filled(form("/T (total) /Ff 1", ""), ""), "may not be filled", fill)
	// So does one two parents down.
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
	// Parents that go round in circles have no top (12.7.4.1), so the field has no
	// full name and may be any field (12.7.4.2): nothing is filled in beside it.
	// Unchanged, the file verifies.
	circle := deep("<< /T (mid) /Parent 5 0 R >>")
	if res, err := p.verifyUnder(circle, fill); err != nil {
		t.Fatal("circle:", err, describeChanges(res))
	}
	refused(t, p, filled(circle, ""), "cannot be followed to an end", fill)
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
	// A child that may be filled does not stand in the way.
	if res, err := p.verifyUnder(filled(form("/T (total)", kids), kids), fill); err != nil {
		t.Fatal(err, describeChanges(res))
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

// xrefStream writes a cross-reference stream as object n, with rows of type,
// offset and index for the numbers that index lists, and ends the file.
func xrefStream(b *bytes.Buffer, n int, index, trailer string, rows ...[3]int) []byte {
	start := b.Len()
	var data []byte
	for _, row := range append(rows, [3]int{1, start, 0}) {
		data = append(data, byte(row[0]))
		data = binary.BigEndian.AppendUint32(data, uint32(row[1]))
		data = binary.BigEndian.AppendUint16(data, uint16(row[2]))
	}
	fmt.Fprintf(b, "%d 0 obj\n<< /Type /XRef /Size %d /W [1 4 2] /Index [%s %d 1] %s /Length %d >>\nstream\n", n, n+1, index, n, trailer, len(data))
	b.Write(data)
	fmt.Fprintf(b, "\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n", start)
	return b.Bytes()
}

// objectStream writes object holder, an object stream with the one member n.
func objectStream(b *bytes.Buffer, holder, n int, body string) {
	index := fmt.Sprintf("%d 0 ", n)
	fmt.Fprintf(b, "%d 0 obj\n%s\nendobj\n", holder, stream(fmt.Sprintf("/Type /ObjStm /N 1 /First %d", len(index)), index+body))
}

// objectsPacked is objects with object n kept in an object stream.
func objectsPacked(n int, bodies ...string) []byte {
	b := bytes.NewBufferString("%PDF-1.7\n")
	holder := len(bodies) + 1
	rows := [][3]int{{0, 0, 65535}}
	for i, body := range bodies {
		if i+1 == n {
			rows = append(rows, [3]int{2, holder, 0})
			continue
		}
		rows = append(rows, [3]int{1, b.Len(), 0})
		fmt.Fprintf(b, "%d 0 obj\n%s\nendobj\n", i+1, body)
	}
	rows = append(rows, [3]int{1, b.Len(), 0})
	objectStream(b, holder, n, bodies[n-1])
	return xrefStream(b, holder+1, fmt.Sprintf("0 %d", holder+1), "/Root 1 0 R", rows...)
}

// packed appends an update that keeps object n in a new object stream.
func packed(signed []byte, n int, body string) []byte {
	last := func(pattern string) string {
		m := regexp.MustCompile(pattern).FindAllSubmatch(signed, -1)
		return string(m[len(m)-1][1])
	}
	size, _ := strconv.Atoi(last(`/Size\s+(\d+)`))
	b := bytes.NewBuffer(bytes.Clone(signed))
	b.WriteString("\n")
	at := b.Len()
	objectStream(b, size, n, body)
	return xrefStream(b, size+1, fmt.Sprintf("%d 1 %d 1", n, size),
		fmt.Sprintf("/Root %s /Prev %s", last(`/Root\s+(\d+ \d+ R)`), last(`startxref\s+(\d+)`)),
		[3]int{2, size, 0}, [3]int{1, at, 0})
}

// A viewer shows the value of a field in every widget below it, whatever value
// a widget has of its own (Poppler and PDFium do). Setting it is filling all of
// them.
func TestParentValueReachesEveryWidget(t *testing.T) {
	p := newParty(t)
	fill := pdf.ChangeOptions{AllowFormFilling: true}
	all := pdf.ChangeOptions{AllowFormFilling: true, AllowAnnotations: true, AllowUncheckedVisibleContent: true}
	// signed is a form whose field 4 has the entries given, with the objects
	// below it numbered from 5; object 5 is on the page.
	form := func(top string, below []string) []string {
		return append([]string{
			"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R] >> >>",
			"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
			"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [5 0 R] >>",
			"<< /T (order) " + top + " >>"}, below...)
	}
	signed := func(top string, below ...string) []byte {
		return p.sign(t, objects("", form(top, below)...), ades.LevelB, nil)
	}
	// The same with field 4 kept in an object stream, where a later value goes
	// into another.
	signedPacked := func(top string, below ...string) []byte {
		return p.sign(t, objectsPacked(4, form(top, below)...), ades.LevelB, nil)
	}
	setPacked := func(file []byte, top, value string) []byte {
		return packed(file, 4, "<< /T (order) "+top+" "+value+" >>")
	}
	widget := func(entries string) string {
		return "<< /Type /Annot /Subtype /Widget /Rect [72 700 400 750] " + entries + " >>"
	}
	set := func(file []byte, top, value string) []byte {
		return update(file, "", map[int]string{4: "<< /T (order) " + top + " " + value + " >>"})
	}
	const kids = "/FT /Tx /Kids [5 0 R]"
	const own = "/Parent 4 0 R /V (100) /Ff 1"

	for _, c := range []struct {
		name, top, value string
		below            []string
	}{
		{"widget without a name", kids, "/V (999)", []string{widget(own)}},
		{"named child", kids, "/V (999)", []string{widget(own + " /T (total)")}},
		{"a value of the same text", kids, "/V (100)", []string{widget(own)}},
		{"empty value of its own", kids, "/V (999)", []string{widget("/Parent 4 0 R /V () /Ff 1")}},
		{"default value of its own", kids, "/V (999)", []string{widget(own + " /DV (100)")}},
		{"parent had a value", kids + " /V (50)", "/V (999)", []string{widget(own)}},
		{"not among the kids", "/FT /Tx", "/V (999)", []string{widget(own)}},
		{"two levels down", "/FT /Tx /Kids [6 0 R]", "/V (999)",
			[]string{widget("/Parent 6 0 R /V (100) /Ff 1"), "<< /Parent 4 0 R /T (mid) /Kids [5 0 R] >>"}},
		{"two levels down under a value", "/FT /Tx /Kids [6 0 R]", "/V (999)",
			[]string{widget("/Parent 6 0 R /Ff 1"), "<< /Parent 4 0 R /T (mid) /V (100) /Kids [5 0 R] >>"}},
		{"two levels down, not among the kids", "/FT /Tx", "/V (999)",
			[]string{widget("/Parent 6 0 R /V (100) /Ff 1"), "<< /Parent 4 0 R /T (mid) /V (100) >>"}},
		{"choice", "/FT /Ch /Opt [(a) (b)] /Kids [5 0 R]", "/V (b) /I [1]",
			[]string{widget("/Parent 4 0 R /V (a) /I [0] /Ff 1")}},
		{"read-only above", kids + " /Ff 1", "/V (999)", []string{widget("/Parent 4 0 R /V (100) /Ff 0")}},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, later := range [][]byte{
				set(signed(c.top, c.below...), c.top, c.value),
				setPacked(signedPacked(c.top, c.below...), c.top, c.value),
			} {
				// The last of two entries of one name counts, so a new V
				// after an old one is a changed value.
				refused(t, p, later, "a form field")
				refused(t, p, later, "may not be filled", fill)
				refused(t, p, later, "may not be filled", all)
			}
		})
	}

	// Where the widget may be filled in, a value it shows is one that changes.
	shown := set(signed(kids, widget("/Parent 4 0 R /V (100)")), kids, "/V (999)")
	refused(t, p, shown, "a field that had a value", fill)
	accepted(t, p, shown, all)
	// An empty value of its own shows nothing: this is filling in.
	blank := widget("/Parent 4 0 R /V ()")
	for _, later := range [][]byte{set(signed(kids, blank), kids, "/V (999)"), setPacked(signedPacked(kids, blank), kids, "/V (999)")} {
		if res, err := p.verifyUnder(later, fill); err != nil {
			t.Fatal(err, describeChanges(res))
		}
	}
}

// Many widgets, each below its own parent over one long chain, do not have the
// chain read again for each of them.
func TestParentChainCost(t *testing.T) {
	p := newParty(t)
	const depth, widgets = 1000, 5000
	for name, c := range map[string]struct{ entry, last string }{
		"named":    {"/T (a)", ""},
		"nameless": {"", ""},
		"circle":   {"/T (a)", "/Parent 5 0 R"},
	} {
		bodies := []string{
			"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R] >> >>",
			"<< /Type /Pages /Kids [3 0 R] /Count 1 >>", "",
			"<< /FT /Tx /T (z) >>"}
		for i := range depth - 1 {
			bodies = append(bodies, fmt.Sprintf("<< %s /Parent %d 0 R >>", c.entry, 6+i))
		}
		bodies = append(bodies, "<< "+c.entry+" "+c.last+" >>")
		var annots strings.Builder
		for range widgets {
			fmt.Fprintf(&annots, "%d 0 R ", len(bodies)+2)
			bodies = append(bodies, "<< /Parent 5 0 R >>", fmt.Sprintf("<< /Subtype /Widget /Parent %d 0 R >>", len(bodies)+1))
		}
		bodies[2] = "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [" + annots.String() + "] >>"
		signed := p.sign(t, objects("", bodies...), ades.LevelB, nil)
		file := update(signed, "", map[int]string{4: "<< /FT /Tx /T (z) /V (9) >>"})
		var err error
		n := allocated(func() { _, err = p.verifyUnder(file, pdf.ChangeOptions{AllowFormFilling: true}) })
		t.Logf("%s: %d MB, %v", name, n>>20, err)
		// Reading the chain for every widget took some gigabytes.
		if n > 300<<20 || errors.Is(err, onecrypto.ErrLimit) {
			t.Errorf("%s: %d MB allocated, %v", name, n>>20, err)
		}
	}
}

// ISO 32000-2 7.3.7: a dictionary is pairs. One that is not, in the signed
// revision, is read differently by different programs, so what a later update
// supplies under a name one of them reads there cannot be judged.
func TestReadTwoWays(t *testing.T) {
	p := newParty(t)
	const widget = "/Type /Annot /Subtype /Widget /Rect [72 600 400 640] /P 3 0 R /F 4 /FT /Tx /Ff 1 /T (total)"
	spellings := map[string]func(key, value string) string{
		"junk value":          func(k, v string) string { return "/Q x " + k + " " + v },
		"junk value, brace":   func(k, v string) string { return "/Q { " + k + " " + v },
		"value in braces":     func(k, v string) string { return "/X { " + k + " " + v + " }" },
		"endobj as a value":   func(k, v string) string { return "/X endobj " + k + " " + v },
		"stray endobj":        func(k, v string) string { return "endobj " + k + " " + v },
		"real in a reference": func(k, v string) string { return k + " " + strings.Replace(v, "90 0 R", "90.0 0 R", 1) },
	}
	file := func(place, entry string) (objects []string, holder int) {
		objects = []string{
			"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R] >> >>",
			"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
			"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [4 0 R] >>",
			"<< " + widget + " >>",
			"<< /T (all) >>",
		}
		switch place {
		case "field":
			objects[3], holder = "<< "+widget+" "+entry+" >>", 4
		case "parent":
			objects[3], objects[4], holder = "<< "+widget+" /Parent 5 0 R >>", "<< /T (all) "+entry+" >>", 5
		case "page":
			// A second page: signing writes the first one anew.
			objects[0] = "<< /Type /Catalog /Pages 2 0 R >>"
			objects[1] = "<< /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >>"
			objects[2] = "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>"
			objects, holder = append(objects, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "+entry+" >>"), 6
		}
		return objects, holder
	}
	check := func(t *testing.T, signed []byte, place string) {
		// What is refused below is the later object, not the file itself.
		if res, err := p.verifyUnder(signed, pdf.ChangeOptions{}); err != nil {
			t.Fatal(place, ": as signed: ", err, describeChanges(res))
		}
		supplied := widget
		if place == "page" {
			supplied = strings.Replace(widget, "/P 3 0 R", "/P 6 0 R", 1)
		}
		later := update(signed, "", map[int]string{90: "<< " + supplied + " /V (999) >>"})
		if res, err := p.verifyUnder(later, pdf.ChangeOptions{}); err == nil {
			t.Fatal(place, ": let through: ", describeChanges(res))
		}
	}
	for place, link := range map[string][2]string{"field": {"/Parent", "90 0 R"}, "parent": {"/Parent", "90 0 R"}, "page": {"/Annots", "[90 0 R]"}} {
		for name, spell := range spellings {
			t.Run(place+" in an object stream, "+name, func(t *testing.T) {
				bodies, holder := file(place, spell(link[0], link[1]))
				check(t, p.sign(t, objectsPacked(holder, bodies...), ades.LevelB, nil), place)
			})
		}
	}
	// Sound, the same file may have an unused object added.
	bodies, _ := file("field", "")
	sound := update(p.sign(t, objectsPacked(4, bodies...), ades.LevelB, nil), "", map[int]string{90: "<< >>"})
	if res, err := p.verifyUnder(sound, pdf.ChangeOptions{}); err != nil {
		t.Fatal("sound: ", err, describeChanges(res))
	}
	t.Run("page, real in a reference", func(t *testing.T) {
		bodies, _ := file("page", "/Annots [90.0 0 R]")
		check(t, p.sign(t, objects("", bodies...), ades.LevelB, nil), "page")
	})
}
