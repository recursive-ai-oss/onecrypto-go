package pdf_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/pdf"
)

// A read-only widget that names field 4 as its parent, listed somewhere else,
// gets the value filled into 4.
func TestStrayChildKeepsItsValue(t *testing.T) {
	p := newParty(t)
	for name, c := range map[string]struct {
		fields string
		objs   []string
	}{
		"listed in /Fields":              {"4 0 R 5 0 R", []string{"<< /Type /Annot /Subtype /Widget /Parent 4 0 R /T (total) /Ff 1 /Rect [72 700 400 750] >>"}},
		"listed under another field":     {"4 0 R 6 0 R", []string{"<< /Type /Annot /Subtype /Widget /Parent 4 0 R /T (total) /Ff 1 /Rect [72 700 400 750] >>", "<< /T (other) /Kids [5 0 R] >>"}},
		"below a node listed in /Fields": {"4 0 R 6 0 R", []string{"<< /Type /Annot /Subtype /Widget /Parent 6 0 R /T (total) /Ff 1 /Rect [72 700 400 750] >>", "<< /T (mid) /Parent 4 0 R /Kids [5 0 R] >>"}},
	} {
		bodies := append([]string{
			"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [" + c.fields + "] /NeedAppearances true >> >>",
			"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
			"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [5 0 R] >>",
			"<< /T (order) /FT /Tx >>"}, c.objs...)
		signed := p.sign(t, objects("", bodies...), ades.LevelB, nil)
		res, err := p.verifyUnder(update(signed, "", map[int]string{4: "<< /T (order) /FT /Tx /V (999) >>"}), pdf.ChangeOptions{AllowFormFilling: true})
		if res == nil || res.AllValid() {
			t.Error(name, ": valid after filling the parent of a read-only field", err)
		}
	}
}

// One long /T above many fields is kept once for each of them.
func TestNamesAboveCost(t *testing.T) {
	p := newParty(t)
	var refs []string
	for i := range 1000 {
		refs = append(refs, fmt.Sprintf("%d 0 R", 5+i))
	}
	bodies := []string{
		"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [" + strings.Join(refs, " ") + "] >> >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
		"<< /T (" + strings.Repeat("a", 1<<20) + ") >>",
	}
	for range refs {
		bodies = append(bodies, "<< /FT /Tx /Parent 4 0 R >>")
	}
	later := update(p.sign(t, objects("", bodies...), ades.LevelB, nil), "", map[int]string{3: "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [] >>"})
	var err error
	if n := allocated(func() { _, err = pdf.Verify(context.Background(), later, nil) }); n > 200<<20 {
		t.Errorf("%d KB file: %d MB allocated, %v", len(later)>>10, n>>20, err)
	}
}
