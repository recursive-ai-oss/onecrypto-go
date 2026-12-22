package xmltree

import (
	"errors"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/internal/errs"
)

var testLimits = Limits{MaxSize: 1 << 20, MaxDepth: 64, MaxNodes: 10000, MaxAttributes: 32, MaxBindings: 128, MaxURILength: 256}

func TestMalformed(t *testing.T) {
	for _, doc := range []string{
		"", " ", "text", "<a>", "</a>", "<a></b>", "<a/><b/>", "<a/>text", "<a><b></a></b>",
		"<!DOCTYPE a><a/>", `<!DOCTYPE a [<!ENTITY e "x">]><a>&e;</a>`, "<a>&nbsp;</a>", "<a>&#0;</a>", "<a>&#x110000;</a>",
		"<a>&#xD800;</a>", "<a>&#99999999999999999999;</a>", "<a>&amp</a>", "<a>& </a>", "<a>]]></a>", "<a>\x01</a>", "<a>\xff</a>",
		"<a>\uFFFF</a>", `<a b="<"/>`, `<a b=c/>`, `<a b="1"c="2"/>`, `<a b="1" b="2"/>`, `<a b="1/>`,
		`<a xmlns:x="urn:x" xmlns:y="urn:x" x:b="1" y:b="2"/>`, `<a xmlns="urn:x" xmlns="urn:y"/>`,
		"<p:a/>", `<a p:b="1"/>`, `<a xmlns:p=""/>`, `<a xmlns="relative"/>`, `<a xmlns:p="../x"/>`,
		`<a xmlns:xml="urn:x"/>`, `<a xmlns:xmlns="urn:x"/>`, `<a xmlns:p="http://www.w3.org/2000/xmlns/"/>`,
		`<a xmlns="http://www.w3.org/XML/1998/namespace"/>`, "<:a/>", "<a:/>", "<a:b:c/>", "<1a/>",
		"<a><!-- -- --></a>", "<a><!--x---></a>", "<a><?xml x?></a>", "<a><?a:b?></a>", "<![CDATA[x]]><a/>",
		` <?xml version="1.0"?><a/>`, `<?xml encoding="UTF-8"?><a/>`, `<?xml version="1.0" standalone="maybe"?><a/>`,
		`<a Id="1"><b Id="1"/></a>`, `<a Id="1"><b ID="1"/></a>`, `<a xml:id="1"><b Id="1"/></a>`,
		"\xfe\xff\x00", "\xfe\xff\xd8\x00", "\xff\xfe<\x00a\x00/\x00>\x00\x00\xdc",
	} {
		if _, err := Parse([]byte(doc), testLimits); !errors.Is(err, errs.ErrFormat) {
			t.Errorf("%q: %v", doc, err)
		}
	}
	for _, doc := range []string{`<?xml version="1.1"?><a/>`, `<?xml version="1.0" encoding="EBCDIC"?><a/>`} {
		if _, err := Parse([]byte(doc), testLimits); !errors.Is(err, errs.ErrUnsupported) {
			t.Errorf("%q: %v", doc, err)
		}
	}
}

func TestLimits(t *testing.T) {
	var attrs strings.Builder
	for i := range 33 {
		attrs.WriteString(" a" + strings.Repeat("x", i) + `="1"`)
	}
	for name, doc := range map[string]string{
		"depth":      strings.Repeat("<a>", 65) + strings.Repeat("</a>", 65),
		"deep":       strings.Repeat("<a>", 300000),
		"nodes":      "<a>" + strings.Repeat("<b/>", 10000) + "</a>",
		"attributes": "<a" + attrs.String() + "/>",
		"uri":        `<a xmlns="urn:` + strings.Repeat("x", 256) + `"/>`,
		"bindings":   strings.Repeat(`<a xmlns:a="urn:a" xmlns:b="urn:b" xmlns:c="urn:c">`, 60) + strings.Repeat("</a>", 60),
		"size":       "<a>" + strings.Repeat("x", 1<<20) + "</a>",
	} {
		if _, err := Parse([]byte(doc), testLimits); !errors.Is(err, errs.ErrLimit) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestTruncated(t *testing.T) {
	doc := `<?xml version="1.0" encoding="UTF-8"?><p:a xmlns:p="urn:p" Id="x"><!--c--><?t d?><![CDATA[y]]>&amp;<b c='&#x41;'/></p:a>`
	if _, err := Parse([]byte(doc), testLimits); err != nil {
		t.Fatal(err)
	}
	for i := range len(doc) {
		if _, err := Parse([]byte(doc[:i]), testLimits); err == nil {
			t.Errorf("accepted %q", doc[:i])
		}
	}
}

func TestOffsetsAndValues(t *testing.T) {
	d, err := Parse([]byte("\xEF\xBB\xBF<a x='1\r\n2\t3&#10;'>\r\n<b />t<c></c></a>"), testLimits)
	if err != nil {
		t.Fatal(err)
	}
	r := d.Root
	if got := r.Attrs[0].Value; got != "1 2 3\n" {
		t.Errorf("attribute %q", got)
	}
	if got := r.Children[0].Data; got != "\n" {
		t.Errorf("text %q", got)
	}
	b, c := r.Children[1], r.Children[3]
	if got := string(d.Source[b.Start:b.End]); got != "<b />" || string(d.Source[b.ContentEnd:b.End]) != "/>" {
		t.Errorf("b %q", got)
	}
	if got := string(d.Source[c.Start:c.ContentEnd]) + "|" + string(d.Source[c.ContentEnd:c.End]); got != "<c>|</c>" {
		t.Errorf("c %q", got)
	}
}
