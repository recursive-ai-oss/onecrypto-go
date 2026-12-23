package pdf_test

import (
	"bytes"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/ades"
)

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
