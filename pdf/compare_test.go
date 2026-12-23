package pdf_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/pdf"
	"recursiveai.org/go/onepdf"
)

// lastObject returns the body of the newest writing of object n.
func lastObject(file []byte, n int) string {
	m := regexp.MustCompile(fmt.Sprintf(`(?s)\n%d 0 obj\s*(<<.*?)\s*endobj`, n)).FindAllSubmatch(file, -1)
	return string(m[len(m)-1][1])
}

func (p party) notValid(t *testing.T, name string, file []byte) {
	t.Helper()
	res, err := p.verifyUnder(file, pdf.ChangeOptions{})
	if err == nil || res != nil && len(res.Signatures) > 0 && res.Signatures[0].Valid() {
		t.Errorf("%s: let through", name)
	}
}

func (p party) valid(t *testing.T, name string, file []byte) {
	t.Helper()
	if res, err := p.verifyUnder(file, pdf.ChangeOptions{}); err != nil || !res.AllValid() {
		t.Errorf("%s: %v", name, err)
	}
}

// ISO 32000-2 7.5.5 and 7.5.6: an update is objects its own cross-reference
// lists, that section, the trailer, startxref, the offset and %%EOF.
func TestUnlistedObjects(t *testing.T) {
	p := newParty(t)
	signed := p.sign(t, plain(), ades.LevelB, func(o *pdf.SignOptions) { o.Certify = 1 })
	last := func(re string) string {
		m := regexp.MustCompile(re).FindAllSubmatch(signed, -1)
		return string(m[len(m)-1][1])
	}
	for _, pad := range []int{0, 5000} {
		b := bytes.NewBuffer(bytes.Clone(signed))
		fmt.Fprintf(b, "\n4 0 obj\n%s\nendobj\n", stream("", "BT /F1 24 Tf 72 720 Td (Pay 10000) Tj ET"))
		x := b.Len()
		fmt.Fprintf(b, "xref\n0 1\n0000000000 65535 f \ntrailer\n<< /Size %s /Root %s /Prev %s >>\nstartxref\n%d\n",
			last(`/Size\s+(\d+)`), last(`/Root\s+(\d+ \d+ R)`), last(`startxref\s+(\d+)`), x)
		if pad > 0 {
			b.WriteString("%" + strings.Repeat("A", pad) + "\n")
		}
		b.WriteString("%%EOF\n")
		p.notValid(t, fmt.Sprint("comment of ", pad), b.Bytes())
	}
}

// ISO 32000-2 7.3.7: the keys of a dictionary are unique.
func TestDuplicateKey(t *testing.T) {
	p := newParty(t)
	signed := p.sign(t, plain(), ades.LevelB, nil)
	body := strings.TrimSuffix(lastObject(signed, 3), ">>")
	p.valid(t, "the page written again", update(signed, "", map[int]string{3: body + " >>"}))
	for _, extra := range []string{"/Contents null", "/Resources null"} {
		p.notValid(t, extra, update(signed, "", map[int]string{3: body + " " + extra + " >>"}))
	}
}

// An object whose header names generation 1 while references and the table
// still say 0.
func TestRenumberedObject(t *testing.T) {
	p := newParty(t)
	signed := p.sign(t, plain(), ades.LevelB, nil)
	file := update(signed, "", map[int]string{3: lastObject(signed, 3)})
	tail := bytes.Replace(file[len(signed):], []byte("3 0 obj"), []byte("3 1 obj"), 1)
	p.notValid(t, "3 1 obj", append(bytes.Clone(signed), tail...))
}

// A file that already held an object its table does not list when it was
// signed. More than 1024 bytes of padding afterwards make a reader that looks
// for startxref near the end search the whole file, and find that object.
func TestPadding(t *testing.T) {
	p := newParty(t)
	base := plain()
	at := bytes.LastIndex(base, []byte("\nxref\n")) + 1
	hidden := "4 0 obj\n" + stream("", "BT /F1 24 Tf 72 720 Td (Pay 10000) Tj ET") + "\nendobj\n"
	original := append(append(bytes.Clone(base[:at]), hidden...), base[at:]...)
	start := regexp.MustCompile(`startxref\n\d+`)
	original = start.ReplaceAll(original, fmt.Appendf(nil, "startxref\n%d", at+len(hidden)))
	for name, file := range map[string][]byte{"hidden object": original, "clean": base} {
		signed := p.sign(t, file, ades.LevelB, nil)
		for _, n := range []int{0, 900} {
			p.valid(t, fmt.Sprint(name, " ", n), append(bytes.Clone(signed), strings.Repeat(" ", n)...))
		}
		for _, pad := range []string{strings.Repeat(" ", 1100), strings.Repeat(" ", 5000), strings.Repeat("\x00", 5000)} {
			p.notValid(t, fmt.Sprintf("%s, %d of %q", name, len(pad), pad[:1]), append(bytes.Clone(signed), pad...))
		}
	}
}

// A second visible signature over the page is accepted only from a signer the
// verifier trusts.
func TestSignatureOverPage(t *testing.T) {
	p, q := newParty(t), newParty(t)
	first := p.sign(t, plain(), ades.LevelB, nil)
	over := func(o *pdf.SignOptions) { o.Rect = &onepdf.Rect{X1: 612, Y1: 792} }
	p.valid(t, "the same signer", p.sign(t, first, ades.LevelB, over))
	file := q.sign(t, first, ades.LevelB, over)
	p.notValid(t, "a signer not trusted", file)
	both := p
	both.trust.Roots = append(p.trust.Roots[:1:1], q.trust.Roots...)
	both.trust.CRLs = append(p.trust.CRLs[:len(p.trust.CRLs):len(p.trust.CRLs)], q.trust.CRLs...)
	both.valid(t, "another signer, trusted", file)
}

func TestPasswordsNotPrinted(t *testing.T) {
	const secret = "correct horse"
	for _, v := range []any{
		pdf.VerifyOptions{Password: secret}, &pdf.VerifyOptions{Password: secret},
		pdf.SignOptions{Password: secret}, &pdf.SignOptions{Password: secret},
		pdf.AugmentOptions{Password: secret}, &pdf.AugmentOptions{Password: secret},
		pdf.ReadOptions{Password: secret}, &pdf.ReadOptions{Password: secret},
		struct{ O pdf.VerifyOptions }{pdf.VerifyOptions{Password: secret}},
	} {
		var log bytes.Buffer
		slog.New(slog.NewTextHandler(&log, nil)).Info("x", "o", v)
		slog.New(slog.NewJSONHandler(&log, nil)).Info("x", "o", v)
		encoded, _ := json.Marshal(v)
		for _, s := range []string{fmt.Sprintf("%v %+v %#v %s", v, v, v, v), log.String(), string(encoded)} {
			if strings.Contains(s, secret) {
				t.Errorf("%T prints its password: %s", v, s)
			}
		}
	}
}
