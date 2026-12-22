package pdf_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/pdf"
	"recursiveai.org/go/onepdf"
	"recursiveai.org/go/onepdf/sign"
)

// saved rewrites the plain file with the writer of the PDF library.
func saved(t *testing.T, options ...onepdf.SaveOption) []byte {
	t.Helper()
	doc, err := onepdf.OpenBytes(plain())
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := doc.Save(&out, options...); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func (p party) lifecycle(t *testing.T, file []byte, password string) []byte {
	t.Helper()
	file = p.sign(t, file, ades.LevelT, func(o *pdf.SignOptions) { o.Password = password })
	file = p.sign(t, file, ades.LevelB, func(o *pdf.SignOptions) { o.Password = password })
	file, err := pdf.Augment(context.Background(), file, ades.LevelLTA, &pdf.AugmentOptions{Timestamper: p.stamps, Validation: p.trust, Password: password})
	if err != nil {
		t.Fatal(err)
	}
	res, err := pdf.Verify(context.Background(), file, &pdf.VerifyOptions{VerifyOptions: p.trust, Password: password})
	if err != nil {
		for _, s := range res.Signatures {
			t.Log(s.Field, s.Error, s.Changes)
		}
		t.Fatal(err)
	}
	return file
}

func TestObjectStreams(t *testing.T) {
	p := newParty(t)
	file := saved(t, onepdf.WithXRefFormat(onepdf.XRefStream), onepdf.WithObjectStreams(true))
	p.lifecycle(t, file, "")

	// The stream that holds the page is written again with another page in
	// it. No cross-reference entry of the page changes.
	signed := p.sign(t, file, ades.LevelB, nil)
	doc, err := onepdf.OpenBytes(signed)
	if err != nil {
		t.Fatal(err)
	}
	page, err := doc.Page(0)
	if err != nil {
		t.Fatal(err)
	}
	original, err := onepdf.OpenBytes(file)
	if err != nil {
		t.Fatal(err)
	}
	// The node of the page tree stays where it was when the file was signed.
	pages := doc.Catalog().Raw("Pages").(onepdf.Ref)
	entry, _ := doc.XRef(pages.Number)
	if entry.Kind != onepdf.EntryCompressed {
		t.Fatal("the page tree is not in an object stream")
	}
	object, err := original.Object(entry.Container)
	if err != nil {
		t.Fatal(err)
	}
	container := object.(*onepdf.Stream)
	content, err := container.Decode()
	if err != nil {
		t.Fatal(err)
	}
	kid := fmt.Sprintf("[%d 0 R]", page.Ref().Number)
	changed := bytes.Replace(content, []byte(kid), []byte(fmt.Sprintf("[%d 0 R]", page.Ref().Number+1)), 1)
	if bytes.Equal(changed, content) {
		t.Fatal("nothing to change")
	}
	n, _ := container.Dict().Int("N")
	first, _ := container.Dict().Int("First")
	attacked := update(signed, "", map[int]string{entry.Container: stream(fmt.Sprintf("/Type /ObjStm /N %d /First %d", n, first), string(changed))})
	res := p.verify(t, attacked)
	if len(res.Signatures) != 0 && res.Signatures[len(res.Signatures)-1].Valid() {
		t.Fatal("a replaced object stream went unnoticed", res.Signatures[0].Changes)
	}
}

func TestEncrypted(t *testing.T) {
	p := newParty(t)
	file := saved(t, onepdf.WithEncryption(onepdf.CipherAES256, "secret", "owner"))
	if _, err := pdf.Sign(context.Background(), file, p.signer, nil); !errors.Is(err, onecrypto.ErrPassphrase) {
		t.Error("without the password:", err)
	}
	p.lifecycle(t, file, "secret")
}

// A signature goes into an empty field that the first signer left, visible,
// and a locked field may not be filled afterwards.
func TestFields(t *testing.T) {
	p := newParty(t)
	file := objects("",
		"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [5 0 R 6 0 R] /SigFlags 3 >> >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Annots [5 0 R 6 0 R] >>",
		stream("", pageText),
		"<< /Type /Annot /Subtype /Widget /FT /Sig /T (Second) /Rect [10 10 200 60] /P 3 0 R >>",
		"<< /Type /Annot /Subtype /Widget /FT /Tx /T (Amount) /Rect [10 100 200 130] /P 3 0 R >>")
	first := p.sign(t, file, ades.LevelB, nil)
	filled := "<< /Type /Annot /Subtype /Widget /FT /Tx /T (Amount) /Rect [10 100 200 130] /P 3 0 R /V (5) >>"
	accepted(t, p, update(first, "", map[int]string{6: filled}), pdf.ChangeOptions{AllowFormFilling: true})
	second := p.sign(t, first, ades.LevelB, func(o *pdf.SignOptions) { o.Field = "Second" })
	p.expect(t, second, "Signature1:valid:B-B Second:valid:B-B")

	moved := "<< /Type /Annot /Subtype /Widget /FT /Tx /T (Amount) /Rect [0 0 612 792] /P 3 0 R /V (5) >>"
	p.expect(t, update(first, "", map[int]string{6: moved}), "Signature1:invalid:B-B")

	locked := p.sign(t, file, ades.LevelB, func(o *pdf.SignOptions) { o.Lock = &lockAll })
	p.expect(t, locked, "Signature1:valid:B-B")
	refused(t, p, update(locked, "", map[int]string{6: filled}), "a locked field", pdf.ChangeOptions{AllowFormFilling: true})
}

var lockAll = sign.FieldLock{Action: sign.LockAll}
