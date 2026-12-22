package xmldsig_test

import (
	"errors"
	"regexp"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/xmldsig"
)

const payment = `<Data Id="data"><Amount>100</Amount></Data>`
const evil = `<Data Id="evil"><Amount>999</Amount></Data>`

// swap replaces old, which must be there.
func swap(t *testing.T, s, old, new string) string {
	t.Helper()
	if !strings.Contains(s, old) {
		t.Fatalf("%q is not in %q", old, s)
	}
	return strings.Replace(s, old, new, 1)
}

// Signature wrapping: the signed element stays somewhere, so the signature
// still verifies, while something else is where an application looks.
func TestWrapping(t *testing.T) {
	s := ecSigner(t)
	signed := sign(t, "<Envelope>"+payment+"</Envelope>", s, &xmldsig.SignOptions{
		References: []xmldsig.SignReference{{URI: "#data", Transforms: []xmldsig.Transform{{Algorithm: xmldsig.ExclusiveC14N}}}},
	})
	moved := swap(t, swap(t, signed, payment, evil), "</Envelope>", "<Wrapper>"+payment+"</Wrapper></Envelope>")
	for name, c := range map[string]string{
		"moved":           moved,
		"into an Object":  swap(t, swap(t, signed, payment, evil), "</ds:Signature>", "<ds:Object>"+payment+"</ds:Object></ds:Signature>"),
		"inside the evil": swap(t, signed, payment, `<Data Id="evil"><Amount>999</Amount>`+payment+`</Data>`),
		"sibling":         swap(t, signed, payment, evil+payment),
	} {
		res, err := xmldsig.Verify([]byte(c), trust(s))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		// The reference hands out the signed element, not the evil one.
		e := res.Signatures[0].References[0].Element
		if e.ID() != "data" || e.Text() != "100" || res.Signatures[0].References[0].WholeDocument {
			t.Errorf("%s: handed out %q %q", name, e.ID(), e.Text())
		}
		other, ok := res.Document.ElementByID("evil")
		if !ok || res.Signatures[0].Covers(other) || res.Signatures[0].Covers(res.Document.Root()) {
			t.Errorf("%s: unsigned data counts as covered", name)
		}
		opts := trust(s)
		opts.MustCover = []xmldsig.Element{other}
		if _, err := res.Document.Verify(opts); !errors.Is(err, xmldsig.ErrNotCovered) {
			t.Errorf("%s: %v", name, err)
		}
	}

	for name, c := range map[string]string{
		"duplicate Id":     swap(t, signed, payment, strings.Replace(payment, "100", "999", 1)+payment),
		"duplicate ID":     swap(t, signed, payment, `<Data ID="data"/>`+payment),
		"duplicate xml:id": swap(t, signed, payment, payment+`<Data xml:id="data"/>`),
		"entity":           `<!DOCTYPE Envelope [<!ENTITY e "x">]>` + signed,
	} {
		if _, err := xmldsig.Verify([]byte(c), trust(s)); !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// A comment does not shorten the text that is read.
	res, err := xmldsig.Verify([]byte(swap(t, signed, ">100<", ">1<!---->00<")), trust(s))
	if err != nil || res.Signatures[0].References[0].Element.Text() != "100" {
		t.Error("comment:", err)
	}

	for name, c := range map[string]struct {
		doc  string
		want error
	}{
		"repointed":      {swap(t, moved, `URI="#data"`, `URI="#evil"`), onecrypto.ErrTampered},
		"no target":      {swap(t, signed, `Id="data"`, `Id="other"`), onecrypto.ErrFormat},
		"no signature":   {"<Envelope>" + payment + "</Envelope>", xmldsig.ErrNoSignatures},
		"XSLT":           {swap(t, signed, xmldsig.ExclusiveC14N+`"></ds:Transform>`, `http://www.w3.org/TR/1999/REC-xslt-19991116"></ds:Transform>`), onecrypto.ErrUnsupported},
		"XPath":          {swap(t, signed, "<ds:Transforms>", `<ds:Transforms><ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116"><ds:XPath>true()</ds:XPath></ds:Transform>`), onecrypto.ErrUnsupported},
		"XPointer":       {swap(t, signed, `URI="#data"`, `URI="#xpointer(//*)"`), onecrypto.ErrUnsupported},
		"file":           {swap(t, signed, `URI="#data"`, `URI="file:///etc/passwd"`), onecrypto.ErrTampered},
		"HMAC":           {swap(t, signed, "ecdsa-sha256", "hmac-sha256"), onecrypto.ErrUnsupported},
		"text injected":  {swap(t, signed, "<ds:SignedInfo>", "<ds:SignedInfo>x"), onecrypto.ErrFormat},
		"two SignedInfo": {swap(t, signed, "<ds:SignatureValue>", "<ds:SignedInfo></ds:SignedInfo><ds:SignatureValue>"), onecrypto.ErrFormat},
	} {
		if _, err := xmldsig.Verify([]byte(c.doc), trust(s)); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The whole signed document buried in the signature of an evil one.
func TestWrappingEnveloped(t *testing.T) {
	s := ecSigner(t)
	signed := sign(t, "<Envelope>"+payment+"</Envelope>", s, nil)
	signature := regexp.MustCompile(`<ds:Signature .*</ds:Signature>`).FindString(signed)
	original := strings.Replace(signed, signature, "", 1)
	wrapped := "<Envelope>" + evil + strings.Replace(signature, "</ds:Signature>", "<ds:Object>"+original+"</ds:Object></ds:Signature>", 1) + "</Envelope>"
	if _, err := xmldsig.Verify([]byte(wrapped), trust(s)); !errors.Is(err, onecrypto.ErrFormat) && !errors.Is(err, onecrypto.ErrTampered) {
		t.Error(err)
	}
	// Data hidden in the signature is covered by nothing and not shown.
	hidden := swap(t, signed, "</ds:Signature>", "<ds:Object>"+evil+"</ds:Object></ds:Signature>")
	res, err := xmldsig.Verify([]byte(hidden), trust(s))
	if err != nil {
		t.Fatal(err)
	}
	e, _ := res.Document.ElementByID("evil")
	view := res.Signatures[0].References[0].Element
	if res.Signatures[0].Covers(e) || len(view.Children()) != 1 || view.Text() != "100" {
		t.Error("unsigned data shows")
	}
}

func TestEmptyNodeSet(t *testing.T) {
	s := ecSigner(t)
	// A signature on its own has nothing left once it is taken out.
	for _, a := range []string{xmldsig.EnvelopedSignature, xmldsig.XPathFilter2} {
		if _, err := xmldsig.Sign(nil, s, &xmldsig.SignOptions{References: []xmldsig.SignReference{{Transforms: []xmldsig.Transform{{Algorithm: a}}}}}); !errors.Is(err, onecrypto.ErrFormat) {
			t.Error(a, err)
		}
	}
	opts := &xmldsig.SignOptions{References: []xmldsig.SignReference{{URI: "#o", Transforms: []xmldsig.Transform{{Algorithm: xmldsig.XPathFilter2}}}}, Objects: []xmldsig.Object{{ID: "o"}}}
	if _, err := xmldsig.Sign(nil, s, opts); !errors.Is(err, onecrypto.ErrFormat) {
		t.Error(err)
	}
}

func TestVerifyLimits(t *testing.T) {
	s := ecSigner(t)
	r := xmldsig.SignReference{Transforms: []xmldsig.Transform{{Algorithm: xmldsig.EnvelopedSignature}}}
	signed := []byte(sign(t, "<a>"+strings.Repeat("<b/>", 100)+"</a>", s, &xmldsig.SignOptions{References: []xmldsig.SignReference{r, r, r}}))
	for name, l := range map[string]xmldsig.Limits{
		"references": {MaxReferences: 2},
		"digested":   {MaxDigested: 1000},
		"nodes":      {MaxNodes: 50},
		"depth":      {MaxDepth: 2},
		"size":       {MaxSize: 100},
	} {
		d, err := xmldsig.Parse(signed, l)
		if err == nil {
			_, err = d.Verify(trust(s))
		}
		if !errors.Is(err, onecrypto.ErrLimit) {
			t.Errorf("%s: %v", name, err)
		}
	}
	two := sign(t, "<a/>", s, &xmldsig.SignOptions{References: []xmldsig.SignReference{{Transforms: []xmldsig.Transform{{Algorithm: xmldsig.EnvelopedSignature}, {Algorithm: xmldsig.ExclusiveC14N}}}}})
	d, err := xmldsig.Parse([]byte(two), xmldsig.Limits{MaxTransforms: 1})
	if err == nil {
		_, err = d.Verify(trust(s))
	}
	if !errors.Is(err, onecrypto.ErrLimit) {
		t.Error("transforms:", err)
	}
}

// What a transform removes from a signed element is not contained in it.
func TestContainsAndXMLID(t *testing.T) {
	s := ecSigner(t)
	signed := sign(t, `<r><a xml:id="  one   two "/></r>`, s, &xmldsig.SignOptions{
		References: []xmldsig.SignReference{{URI: "", Transforms: []xmldsig.Transform{{Algorithm: xmldsig.XPathFilter2}, {Algorithm: xmldsig.ExclusiveC14N}}}},
	})
	injected := strings.Replace(signed, "</ds:Signature>", `<ds:Object><x Id="added"/></ds:Object></ds:Signature>`, 1)
	res, err := xmldsig.Verify([]byte(injected), trust(s))
	if err != nil {
		t.Fatal(err)
	}
	signedRoot := res.Signatures[0].References[0].Element
	added, ok := res.Document.ElementByID("added")
	if !ok || signedRoot.Contains(added) || !res.Document.Root().Contains(added) {
		t.Error("an element inside the signature counts as contained")
	}
	a, ok := res.Document.ElementByID("one two")
	if !ok || a.ID() != "one two" || !signedRoot.Contains(a) {
		t.Error("xml:id is not normalized:", ok, a.ID())
	}
	if _, err := xmldsig.Parse([]byte(`<r><a xml:id="x"/><b xml:id=" x "/></r>`), xmldsig.Limits{}); err == nil {
		t.Error("two elements with one ID")
	}
}
