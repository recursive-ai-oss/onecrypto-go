package pdf_test

// Fields of one full name are one field (ISO 32000-2 12.7.4.2), however the
// name is written.

import (
	"fmt"
	"testing"

	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/pdf"
	"recursiveai.org/go/onepdf/sign"
)

// namedForm is a signed page with the fields and annotations given; the objects
// given are numbered from 5 on.
func namedForm(t *testing.T, p party, fields, annots string, more ...string) []byte {
	return p.sign(t, objects("", append([]string{
		"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [" + fields + "] >> >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [" + annots + "] >>",
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"}, more...)...), ades.LevelB, nil)
}

func widgetAt(y int, entries string) string {
	return fmt.Sprintf("<< /Type /Annot /Subtype /Widget /Rect [72 %d 400 %d] %s >>", y, y+40, entries)
}

func TestOneNameIsOneField(t *testing.T) {
	p := newParty(t)
	const (
		total = "/FT /Tx /T (total)"
		fixed = "/V (100) /Ff 1"
		kid   = "/Parent 7 0 R /T (total)"
	)
	// Object 5 is given a value; object 6 shows one that may not change.
	pair := func(other string, more ...string) []string {
		return append([]string{widgetAt(600, total), widgetAt(700, other)}, more...)
	}
	cases := map[string]struct {
		fields, annots string
		objs           []string
		top            string
	}{
		"two kids": {"7 0 R", "5 0 R 6 0 R", []string{widgetAt(600, kid), widgetAt(700, kid+" "+fixed),
			"<< /T (order) /FT /Tx /Kids [5 0 R 6 0 R] >>"}, kid},
		"period in a name": {"7 0 R 6 0 R", "5 0 R 6 0 R", []string{widgetAt(600, kid), widgetAt(700, "/FT /Tx /T (order.total) "+fixed),
			"<< /T (order) /FT /Tx /Kids [5 0 R] >>"}, kid},
		"kid without parent": {"5 0 R 7 0 R", "5 0 R 6 0 R", pair(total+" "+fixed, "<< /T (order) /FT /Tx /Kids [6 0 R] >>"), total},
		"stray parent": {"5 0 R", "5 0 R 6 0 R", []string{widgetAt(600, "/FT /Tx /T (order.total)"), widgetAt(700, kid+" "+fixed),
			"<< /T (order) /FT /Tx >>"}, "/FT /Tx /T (order.total)"},
		"listed under another": {"5 0 R 7 0 R", "5 0 R 6 0 R", []string{widgetAt(600, "/FT /Tx /T (order.total)"), widgetAt(700, "/Parent 8 0 R /T (total) "+fixed),
			"<< /T (other) /FT /Tx /Kids [6 0 R] >>", "<< /T (order) /FT /Tx >>"}, "/FT /Tx /T (order.total)"},
		"unlisted, named by its parent": {"5 0 R", "5 0 R 6 0 R", pair("/Parent 7 0 R", "<< /T (total) /FT /Tx "+fixed+" >>"), total},
		"unlisted, subtype by reference": {"5 0 R", "5 0 R 6 0 R", []string{widgetAt(600, total),
			"<< /Type /Annot /Subtype 7 0 R /Rect [72 700 400 740] " + total + " " + fixed + " >>", "/Widget"}, total},
		"name by reference": {"5 0 R 6 0 R", "5 0 R 6 0 R", pair("/FT /Tx /T 7 0 R "+fixed, "(total)"), total},
		"added to a field above": {"7 0 R 8 0 R", "5 0 R 6 0 R", []string{widgetAt(600, "/Parent 7 0 R /T (x)"), widgetAt(700, "/Parent 8 0 R /T (x) "+fixed),
			"<< /T (a) /FT /Tx /Kids [5 0 R] >>", "<< /T (a) /FT /Tx /Kids [6 0 R] >>"}, "/Parent 7 0 R /T (x)"},
	}
	// Other ways to write the same name, and names that not every viewer may
	// read alike.
	for _, name := range []string{
		"(total.)", "(.total)", "<FEFF0074006F00740061006C>", "<FFFE74006F00740061006C00>", "<EFBBBF746F74616C>",
		"<FEFF001B0065006E001B0074006F00740061006C>", "(to\\164al)", "(total\\000)", "<FEFFFEFF0074006F00740061006C>",
		"(total\\177)", "/total",
	} {
		cases["written "+name] = struct {
			fields, annots string
			objs           []string
			top            string
		}{"5 0 R 6 0 R", "5 0 R 6 0 R", pair("/FT /Tx /T " + name + " " + fixed), total}
	}
	for name, c := range cases {
		top := c.top
		signed := namedForm(t, p, c.fields, c.annots, c.objs...)
		file := update(signed, "", map[int]string{5: widgetAt(600, top+" /V (999)")})
		if res, err := p.verifyUnder(file, everything); err == nil {
			t.Errorf("%s: accepted: %+v", name, res.Signatures[0].Changes)
		}
	}
}

// Fields of one name that are all empty and may be filled in still are, and so
// is a widget that does not name its parent.
func TestOneNameFilled(t *testing.T) {
	p := newParty(t)
	fill := pdf.ChangeOptions{AllowFormFilling: true}
	const total = "/FT /Tx /T (total)"
	for name, c := range map[string]struct {
		fields, annots string
		objs           []string
		set            map[int]string
	}{
		"two empty fields": {"5 0 R 6 0 R", "5 0 R 6 0 R", []string{widgetAt(600, total), widgetAt(700, total)},
			map[int]string{5: widgetAt(600, total+" /V (7)")}},
		"widgets without parent": {"5 0 R", "6 0 R 7 0 R", []string{"<< " + total + " /Kids [6 0 R 7 0 R] >>", widgetAt(600, ""), widgetAt(700, "")},
			map[int]string{5: "<< " + total + " /Kids [6 0 R 7 0 R] /V (7) >>"}},
		"a widget the form does not list": {"5 0 R", "5 0 R 6 0 R", []string{widgetAt(600, total), widgetAt(700, total)},
			map[int]string{5: widgetAt(600, total+" /V (7)")}},
		"a child without parent": {"5 0 R 7 0 R", "5 0 R 6 0 R", []string{widgetAt(600, total), widgetAt(700, total),
			"<< /T (order) /FT /Tx /Kids [6 0 R] >>"}, map[int]string{5: widgetAt(600, total+" /V (7)")}},
	} {
		signed := namedForm(t, p, c.fields, c.annots, c.objs...)
		if res, err := p.verifyUnder(update(signed, "", c.set), fill); err != nil || !res.AllValid() {
			var changes []pdf.Change
			if res != nil {
				changes = res.Signatures[0].Changes
			}
			t.Errorf("%s: %v %+v", name, err, changes)
		}
	}
}

// An empty value of its own shows nothing, so the widget that has one is
// redrawn with the value of the field above it. What the widget then looks like
// cannot be checked.
func TestEmptyValueRedrawn(t *testing.T) {
	p := newParty(t)
	const order = "<< /T (order) /FT /Tx /Kids [6 0 R] "
	signed := namedForm(t, p, "5 0 R", "6 0 R", order+">>", widgetAt(700, "/Parent 5 0 R /V ()"))
	file := update(signed, "", map[int]string{5: order + "/V (42) >>", 6: widgetAt(700, "/Parent 5 0 R /V () /AP << /N 90 0 R >>"), 90: appearanceOf("42")})
	if res, err := p.verifyUnder(file, everything); err != nil || !res.AllValid() {
		t.Fatal(err)
	}
}

// A value of one type is none for a field of another, and a lock names fields
// the way they are compared.
func TestOneNameTypesAndLocks(t *testing.T) {
	p := newParty(t)
	const total = "/FT /Tx /T (total)"
	fill := pdf.ChangeOptions{AllowFormFilling: true}
	filled := map[int]string{5: widgetAt(600, total+" /V (7)")}
	mixed := namedForm(t, p, "5 0 R 6 0 R", "5 0 R 6 0 R", widgetAt(600, total), widgetAt(700, "/FT /Btn /T (total)"))
	if _, err := p.verifyUnder(update(mixed, "", filled), fill); err == nil {
		t.Error("a text put into the name of a check box was accepted")
	}
	for _, listed := range []string{"amount", "amount.", ".amount"} {
		locked := p.sign(t, fieldFile("/FT /Tx"), ades.LevelB, func(o *pdf.SignOptions) {
			o.Lock = &sign.FieldLock{Action: sign.LockInclude, Fields: []string{listed}}
		})
		never(t, p, update(locked, "", map[int]string{5: "<< " + widgetText + " /FT /Tx /V (7) /AP << /N 90 0 R >> >>", 90: appearanceOf("7")}))
	}
}
