package pdf_test

// What an update may do to links and other annotations, whatever the options
// say, and what a field may be given.

import (
	"bytes"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/pdf"
)

const (
	bank   = "/A << /S /URI /URI (https://bank.example) >>"
	evil   = "/A << /S /URI /URI (https://evil.example) >>"
	script = "/A << /S /JavaScript /JS (app.alert(1)) >>"
)

// invisibleLink is a link over the whole page that shows nothing.
func invisibleLink(entries string) string {
	return "<< /Type /Annot /Subtype /Link /Rect [0 0 612 792] /Border [0 0 0] " + entries + " >>"
}

// linkPage is a page whose annotations are those given, object 5 and the
// objects from 6 on.
func linkPage(annots string, more ...string) []byte {
	return objects("", append([]string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [" + annots + "] >>",
		"<< >>"}, more...)...)
}

// listing adds object 90 to the annotations of a page.
func listing(page string) string {
	at := strings.Index(page, "/Annots")
	at += strings.Index(page[at:], "]")
	return page[:at] + " 90 0 R" + page[at:]
}

func certify3(o *pdf.SignOptions) { o.Certify = 3 }

func TestSignedLinkStays(t *testing.T) {
	p := newParty(t)
	for _, signed := range []struct{ name, link string }{{"direct", bank}, {"destination", "/Dest [3 0 R /Fit]"}} {
		file := p.sign(t, linkPage("5 0 R", invisibleLink(signed.link)), ades.LevelB, certify3)
		for _, entries := range []string{evil, script, "/Dest [3 0 R /FitB]", signed.link + " /AA << /D << /S /JavaScript /JS (1) >> >>", signed.link + " /PA << /S /URI /URI (https://evil.example) >>", ""} {
			never(t, p, update(file, "", map[int]string{5: invisibleLink(entries)}))
		}
		never(t, p, update(file, "", map[int]string{5: "null"}))
		// Deleted: the number is freed.
		m := regexp.MustCompile(`startxref\s+(\d+)`).FindAllSubmatch(file, -1)
		size := regexp.MustCompile(`/Size\s+(\d+)`).FindAllSubmatch(file, -1)
		root := regexp.MustCompile(`/Root\s+(\d+ \d+ R)`).FindAllSubmatch(file, -1)
		free := append(bytes.Clone(file), []byte("\nxref\n5 1\n0000000000 00001 f \ntrailer\n<< /Size "+string(size[len(size)-1][1])+
			" /Root "+string(root[len(root)-1][1])+" /Prev "+string(m[len(m)-1][1])+" >>\nstartxref\n"+strconv.Itoa(len(file)+1)+"\n%%EOF\n")...)
		never(t, p, free)
		// Its date is not where it leads.
		dated := update(file, "", map[int]string{5: invisibleLink(signed.link + " /M (D:20260101000000Z)")})
		if res, err := p.verifyUnder(dated, pdf.ChangeOptions{AllowAnnotations: true}); err != nil || !res.AllValid() {
			t.Fatal(signed.name, err)
		}
	}
	// The action in an object of its own.
	file := p.sign(t, linkPage("5 0 R", invisibleLink("/A 6 0 R"), "<< /S /URI /URI (https://bank.example) >>"), ades.LevelB, certify3)
	never(t, p, update(file, "", map[int]string{6: "<< /S /URI /URI (https://evil.example) >>"}))
	never(t, p, update(file, "", map[int]string{6: "<< /S /JavaScript /JS (app.alert(1)) >>"}))
}

func TestAddedLink(t *testing.T) {
	p := newParty(t)
	signed := p.sign(t, linkPage(""), ades.LevelB, certify3)
	page := strings.Replace(lastBody(signed, "3"), "[", "[ ", 1)
	add := func(link string, more ...string) []byte {
		changed := map[int]string{3: listing(page), 90: link}
		for i, o := range more {
			changed[91+i] = o
		}
		return update(signed, "", changed)
	}
	annotate := pdf.ChangeOptions{AllowAnnotations: true}
	for _, file := range [][]byte{
		add(invisibleLink(evil)),
		add(invisibleLink("/A << /S /URI /URI (HTTP://example.org/?at=data:1) >>")),
		add(invisibleLink("/A << /S /GoTo /D [3 0 R /Fit] >>")),
		add(invisibleLink("/Dest [3 0 R /Fit]")),
		add(invisibleLink("/A 91 0 R"), "<< /S /URI /URI 92 0 R >>", "(mailto:a@example.org)"),
	} {
		for _, o := range []pdf.ChangeOptions{annotate, everything} {
			res, err := p.verifyUnder(file, o)
			if err != nil || !res.AllValid() {
				t.Fatal(err)
			}
			if !slices.ContainsFunc(res.Signatures[0].Changes, func(c pdf.Change) bool {
				return c.Object == 90 && c.Allowed && c.Description == "a link was added"
			}) {
				t.Fatalf("the link is not listed: %+v", res.Signatures[0].Changes)
			}
		}
	}
	for _, entries := range []string{
		script,
		"/AA << /PO << /S /JavaScript /JS (app.alert(1)) >> >>",
		"/PA << /S /URI /URI (https://evil.example) >>",
		"/A << /S /URI /URI (https://evil.example) /Next << /S /JavaScript /JS (1) >> >>",
		"/A << /S /Launch /F (cmd.exe) >>",
		"/A << /S /SubmitForm /F (https://evil.example) >>",
		"/A << /S /GoToR /F (other.pdf) /D [0 /Fit] >>",
		"/A << /URI (https://evil.example) >>",
		"/A << /S /URI >>",
		"/A << /S /URI /URI (javascript:app.alert(1)) >>",
		"/A << /S /URI /URI ( Java\\tScript:alert\\(1\\)) >>",
		"/A << /S /URI /URI (data:text/html,x) >>",
		"/A << /S /URI /URI (vbscript:x) >>",
		"/A << /S /URI /URI (page.html) >>",
		"/A << /S /URI /URI (file:///etc/passwd) >>",
		"/A << /S /URI /URI (https://example.org/a b) >>",
		"/A << /S /URI /URI <feff006a006100760061007300630072006900700074003a0031> >>",
		"/A << /S /URI /URI <efbbbf6a6176617363726970743a31> >>",
	} {
		never(t, p, add(invisibleLink(entries)))
	}
	never(t, p, add(invisibleLink("/A 91 0 R"), "<< /S /JavaScript /JS (app.alert(1)) >>"))

	// A link that cannot be listed is not accepted.
	changed := map[int]string{}
	refs := ""
	for i := range 300 {
		changed[100+i] = invisibleLink(evil)
		refs += " " + strconv.Itoa(100+i) + " 0 R"
	}
	changed[3] = strings.Replace(page, "[", "["+refs, 1)
	never(t, p, update(signed, "", changed))
}

// A browser drops leading control bytes before the scheme, and PDF text reads
// some of them as accents, so an address is taken only as its bytes are.
func TestScriptAddressControlByte(t *testing.T) {
	p := newParty(t)
	signed := p.sign(t, linkPage(""), ades.LevelB, certify3)
	for b := range 33 {
		for _, address := range []string{`javascript:app.alert\(1\)`, "https://example.org/"} {
			uri := fmt.Sprintf("/A << /S /URI /URI (\\%03o%s) >>", b, address)
			never(t, p, update(signed, "", map[int]string{3: listing(lastBody(signed, "3")), 90: invisibleLink(uri)}))
		}
	}
}

// ISO 32000-2 12.7.5: the value of a field is of its type, filled in for the
// first time or not.
func TestFieldValueType(t *testing.T) {
	p := newParty(t)
	widget := func(entries string) string {
		return "<< " + widgetText + " " + entries + " /AP << /N 90 0 R >> >>"
	}
	for _, c := range []struct {
		kind   string
		values []string
	}{
		{"/FT /Tx", []string{"10000", "/Yes", "[(a)]", "<< >>", "true"}},
		{"/FT /Ch /Opt [(a)]", []string{"10000", "/Yes", "[1]", "<< >>"}},
	} {
		signed := p.sign(t, fieldFile(c.kind), ades.LevelB, nil)
		for _, v := range c.values {
			file := update(signed, "", map[int]string{5: widget(c.kind + " /V " + v), 90: appearanceOf("7")})
			never(t, p, file)
			if _, err := p.verifyUnder(file, pdf.ChangeOptions{AllowFormFilling: true}); err == nil {
				t.Fatal("accepted", c.kind, v)
			}
		}
	}
}
