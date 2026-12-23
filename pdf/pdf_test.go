package pdf_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/pdf"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/tsp"
	"recursiveai.org/go/onepdf"
)

// objects writes a whole file of numbered objects with a cross-reference table.
func objects(trailer string, bodies ...string) []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n")
	var offsets []int
	for i, body := range bodies {
		offsets = append(offsets, b.Len())
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, body)
	}
	start := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(bodies)+1)
	for _, o := range offsets {
		fmt.Fprintf(&b, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R %s >>\nstartxref\n%d\n%%%%EOF\n", len(bodies)+1, trailer, start)
	return b.Bytes()
}

func stream(dict, content string) string {
	return fmt.Sprintf("<< %s /Length %d >>\nstream\n%s\nendstream", dict, len(content), content)
}

const pageText = "BT /F1 24 Tf 72 720 Td (Pay 100) Tj ET"

func plain() []byte {
	return objects("",
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >> >>",
		stream("", pageText))
}

// update appends an incremental update that writes the objects given.
func update(data []byte, trailer string, changed map[int]string) []byte {
	last := func(pattern string) string {
		m := regexp.MustCompile(pattern).FindAllSubmatch(data, -1)
		return string(m[len(m)-1][1])
	}
	prev, root := last(`startxref\s+(\d+)`), last(`/Root\s+(\d+ \d+ R)`)
	size, _ := strconv.Atoi(last(`/Size\s+(\d+)`))
	b := bytes.NewBuffer(bytes.Clone(data))
	b.WriteString("\n")
	var table strings.Builder
	var numbers []int
	for n := range changed {
		numbers = append(numbers, n)
	}
	slices.Sort(numbers)
	for _, n := range numbers {
		fmt.Fprintf(&table, "%d 1\n%010d 00000 n \n", n, b.Len())
		fmt.Fprintf(b, "%d 0 obj\n%s\nendobj\n", n, changed[n])
		size = max(size, n+1)
	}
	start := b.Len()
	fmt.Fprintf(b, "xref\n%strailer\n<< /Size %d /Root %s /Prev %s %s >>\nstartxref\n%d\n%%%%EOF\n", table.String(), size, root, prev, trailer, start)
	return b.Bytes()
}

// party is a signer and what is needed to judge it.
type party struct {
	signer cms.Signer
	trust  ades.VerifyOptions
	stamps ades.Timestamper
}

// failer is what setting up a party needs of a test.
type failer interface {
	Helper()
	Fatal(args ...any)
}

func newParty(t failer) party {
	t.Helper()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	x := func(c *pkix.Certificate) *x509.Certificate {
		out, err := c.X509()
		must(err)
		return out
	}
	ca, err := pkix.NewCA("Test Root")
	must(err)
	id, err := ca.IssueSigner("signer@example.org")
	must(err)
	tsa, err := ca.IssueTimeStamping("Test TSA")
	must(err)
	crl, err := ca.Revoke(0)
	must(err)
	authority := &tsp.Authority{Certificate: x(tsa.Certificate), Key: tsa.PrivateKey, TSAPolicy: asn1.ObjectIdentifier{1, 2, 3}}
	return party{
		signer: cms.Signer{Key: id.PrivateKey, Certificate: x(id.Certificate)},
		trust:  ades.VerifyOptions{Roots: []*x509.Certificate{x(ca.Certificate)}, CRLs: []*pkix.CRL{crl}},
		stamps: ades.TimestamperFunc(func(_ context.Context, h crypto.Hash, digest []byte) ([]byte, error) {
			q, err := tsp.NewRequest(h, digest, nil)
			if err != nil {
				return nil, err
			}
			raw, err := authority.Respond(q.Raw, time.Now())
			if err != nil {
				return nil, err
			}
			r, err := tsp.ParseResponse(raw, policy.Limits{})
			if err != nil {
				return nil, err
			}
			return r.Token, nil
		}),
	}
}

func (p party) sign(t testing.TB, file []byte, level ades.Level, change func(*pdf.SignOptions)) []byte {
	t.Helper()
	o := &pdf.SignOptions{}
	o.Level, o.Timestamper, o.Validation = level, p.stamps, &p.trust
	if change != nil {
		change(o)
	}
	out, err := pdf.Sign(context.Background(), file, p.signer, o)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return out
}

func (p party) verify(t testing.TB, file []byte) *pdf.Result {
	t.Helper()
	res, err := pdf.Verify(context.Background(), file, &pdf.VerifyOptions{VerifyOptions: p.trust})
	if res == nil {
		t.Fatalf("verify: %v", err)
	}
	if (err == nil) != res.AllValid() {
		t.Fatalf("error %v but AllValid %v", err, res.AllValid())
	}
	return res
}

func describe(r *pdf.Result) string {
	var out []string
	for _, s := range r.Signatures {
		word := "valid"
		if !s.Valid() {
			word = "invalid"
		}
		out = append(out, fmt.Sprintf("%s:%s:%s", s.Field, word, s.Level))
	}
	return strings.Join(out, " ")
}

func (p party) expect(t testing.TB, file []byte, want string) *pdf.Result {
	t.Helper()
	res := p.verify(t, file)
	if got := describe(res); got != want {
		for _, s := range res.Signatures {
			t.Log(s.Field, s.Err, s.Changes)
		}
		t.Fatalf("got %q, want %q", got, want)
	}
	return res
}

func TestLevels(t *testing.T) {
	p := newParty(t)
	for level, want := range map[ades.Level]string{
		ades.LevelB:   "Signature1:valid:B-B",
		ades.LevelT:   "Signature1:valid:B-T",
		ades.LevelLT:  "Signature1:valid:B-LT",
		ades.LevelLTA: "Signature1:valid:B-LTA Timestamp1:valid:",
	} {
		signed := p.sign(t, plain(), level, nil)
		if !bytes.HasPrefix(signed, plain()) {
			t.Fatal("not an incremental update")
		}
		res := p.verify(t, signed)
		if got := describe(res); !strings.HasPrefix(got, want) {
			for _, s := range res.Signatures {
				t.Log(s.Err, s.Changes)
			}
			t.Errorf("level %v: %q", level, got)
		}
		if !res.AllValid() {
			t.Errorf("level %v is not all valid", level)
		}
	}
}

func TestAugmentAndSecondSignature(t *testing.T) {
	p := newParty(t)
	file := p.sign(t, plain(), ades.LevelB, nil)
	o := &pdf.AugmentOptions{Timestamper: p.stamps, Validation: p.trust}
	for _, level := range []ades.Level{ades.LevelT, ades.LevelLT, ades.LevelLTA, ades.LevelLTA} {
		out, err := pdf.Augment(context.Background(), file, level, o)
		if err != nil {
			t.Fatal(level, err)
		}
		if !p.verify(t, out).AllValid() {
			t.Fatal(level, describe(p.verify(t, out)))
		}
		file = out
	}
	if n := len(p.verify(t, file).Signatures); n != 3 {
		t.Fatalf("%d entries after renewal", n)
	}
	// An invisible second signature changes nothing about the first. One in a
	// new visible field is accepted because its signer is trusted.
	if res := p.verify(t, p.sign(t, file, ades.LevelB, nil)); !res.AllValid() {
		t.Fatal(describe(res))
	}
	visible := p.sign(t, file, ades.LevelB, func(o *pdf.SignOptions) { o.Rect = &onepdf.Rect{X1: 200, Y1: 100} })
	accepted(t, p, visible, pdf.ChangeOptions{})
	// A visible signature by someone not trusted may hide signed content.
	stranger := newParty(t)
	shown := stranger.sign(t, file, ades.LevelB, func(o *pdf.SignOptions) { o.Rect = &onepdf.Rect{X1: 612, Y1: 792} })
	res, _ := pdf.Verify(context.Background(), shown, &pdf.VerifyOptions{VerifyOptions: p.trust})
	if s := res.Signatures[0]; s.Valid() || !s.DisallowedChanges {
		t.Fatal("a visible signature by a stranger was let through")
	}
}

// One signature dictionary shown a second time, large, is not what its signer
// signed.
func TestBorrowedSignature(t *testing.T) {
	p := newParty(t)
	file := p.sign(t, plain(), ades.LevelB, nil)
	file = p.sign(t, file, ades.LevelB, nil)
	doc, err := onepdf.OpenBytes(file)
	if err != nil {
		t.Fatal(err)
	}
	var refs []string
	var value onepdf.Ref
	for _, name := range []string{"Signature1", "Signature2"} {
		field := doc.Form().Find(name).Dict()
		refs = append(refs, fmt.Sprintf("%d 0 R", field.Ref().Number))
		value, _ = field.Raw("V").(onepdf.Ref)
	}
	page := fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >> /Annots [%s 90 0 R] >>", strings.Join(refs, " "))
	widget := fmt.Sprintf("<< /Type /Annot /Subtype /Widget /FT /Sig /T (copy) /Rect [0 0 612 792] /V %d 0 R >>", value.Number)
	res := p.verify(t, update(file, "", map[int]string{3: page, 90: widget}))
	for _, s := range res.Signatures {
		if s.Valid() {
			t.Errorf("%s is valid: %v", s.Field, s.Changes)
		}
	}
}

func TestCertification(t *testing.T) {
	p := newParty(t)
	file := p.sign(t, plain(), ades.LevelB, func(o *pdf.SignOptions) { o.Certify = 1 })
	_, err := pdf.Sign(context.Background(), file, p.signer, nil)
	if !errors.Is(err, pdf.ErrCertification) || !errors.Is(err, onecrypto.ErrPolicy) {
		t.Fatal(err)
	}
	// Validation data and document time-stamps stay allowed.
	out, err := pdf.Augment(context.Background(), file, ades.LevelLTA, &pdf.AugmentOptions{Timestamper: p.stamps, Validation: p.trust})
	if err != nil {
		t.Fatal(err)
	}
	if res := p.verify(t, out); !res.AllValid() {
		for _, s := range res.Signatures {
			t.Log(s.Err, s.Changes)
		}
		t.Fatal(describe(res))
	}
}

// Each of these leaves the signature itself intact and changes what the file
// shows, or might.
func TestLaterChanges(t *testing.T) {
	p := newParty(t)
	signed := p.sign(t, plain(), ades.LevelB, nil)
	evil := stream("", "BT /F1 24 Tf 72 720 Td (Pay 999) Tj ET")
	page := "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << >> >>"
	for name, file := range map[string][]byte{
		"page content":        update(signed, "", map[int]string{4: evil}),
		"content as info":     update(signed, "/Info 4 0 R", map[int]string{4: evil}),
		"content as xref":     update(signed, "", map[int]string{4: stream("/Type /XRef", "BT ET")}),
		"page":                update(signed, "", map[int]string{3: page}),
		"content as metadata": update(signed, "", map[int]string{1: "<< /Type /Catalog /Pages 2 0 R /Metadata 4 0 R >>", 4: evil}),
		"content as store":    update(signed, "", map[int]string{1: "<< /Type /Catalog /Pages 2 0 R /DSS << /Certs [4 0 R] >> >>", 4: evil}),
		"new page tree":       update(signed, "", map[int]string{1: "<< /Type /Catalog /Pages 90 0 R >>", 90: "<< /Type /Pages /Kids [] /Count 0 >>"}),
		"trailing data":       append(bytes.Clone(signed), "9 0 obj\n<<>>\nendobj\n"...),
	} {
		res := p.verify(t, file)
		if len(res.Signatures) == 0 {
			continue // the signature is gone, so nothing is reported valid
		}
		if s := res.Signatures[0]; s.Valid() || !s.LaterRevisions || res.AllValid() {
			t.Errorf("%s: reported valid, changes %v", name, s.Changes)
		}
	}
	// A comment or a new, unused object is reported and allowed.
	res := p.expect(t, update(signed, "", map[int]string{90: "<< >>"}), "Signature1:valid:B-B")
	if !res.Signatures[0].LaterRevisions {
		t.Error("the added bytes were not reported")
	}
	// Without the analysis nothing is said for a signature with later data.
	res, _ = pdf.Verify(context.Background(), update(signed, "", map[int]string{90: "<< >>"}), &pdf.VerifyOptions{VerifyOptions: p.trust, SkipChangeAnalysis: true})
	if res.AllValid() {
		t.Error("valid without analysis")
	}
}

// A reference that led nowhere when signing may not be given a target.
func TestSuppliedReference(t *testing.T) {
	p := newParty(t)
	file := objects("", "<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 40 0 R >>")
	signed := p.sign(t, file, ades.LevelB, nil)
	p.expect(t, signed, "Signature1:valid:B-B")
	p.expect(t, update(signed, "", map[int]string{40: stream("", "BT ET")}), "Signature1:invalid:B-B")
}

func TestByteRange(t *testing.T) {
	p := newParty(t)
	signed := p.sign(t, plain(), ades.LevelB, nil)
	fields, err := pdf.SignatureFields(context.Background(), signed, nil)
	if err != nil || len(fields) != 1 || fields[0].Err != nil {
		t.Fatal(fields, err)
	}
	r := fields[0].ByteRange
	label := bytes.Index(signed, []byte("/ByteRange"))
	at := label + bytes.IndexByte(signed[label:], '[')
	end := at + bytes.IndexByte(signed[at:], ']') + 1
	replace := func(a, b, c, d int64) []byte {
		numbers := fmt.Sprintf("[%d %d %d %d]", a, b, c, d)
		if len(numbers) > end-at {
			t.Fatal("no room")
		}
		out := bytes.Clone(signed)
		copy(out[at:end], numbers+strings.Repeat(" ", end-at))
		return out
	}
	for name, file := range map[string][]byte{
		"head":    replace(1, r[1]-1, r[2], r[3]),
		"gap":     replace(0, r[1]-10, r[2], r[3]),
		"wider":   replace(0, r[1], r[2]+1, r[3]-1),
		"tail":    replace(0, r[1], r[2], r[3]-20),
		"overlap": replace(0, r[1], r[1], r[3]),
		"beyond":  replace(0, r[1], r[2], r[3]+1),
		"huge":    replace(0, r[1], 999999999, 999999999),
	} {
		res := p.verify(t, file)
		if len(res.Signatures) != 1 || res.AllValid() || !errors.Is(res.Signatures[0].Err, onecrypto.ErrFormat) && name != "wider" {
			t.Errorf("%s: %v", name, res.Signatures[0].Err)
		}
	}
	// Every byte of the signed part and of Contents counts.
	for _, i := range []int{20, int(r[1]) + 40, int(r[2]) + 3} {
		out := bytes.Clone(signed)
		out[i] ^= 1
		if res, _ := pdf.Verify(context.Background(), out, &pdf.VerifyOptions{VerifyOptions: p.trust}); res.AllValid() {
			t.Errorf("byte %d: still valid", i)
		}
	}
}

func TestTwoPhase(t *testing.T) {
	p := newParty(t)
	certificateOnly := p.signer
	certificateOnly.Key = nil
	prepared, err := pdf.Prepare(context.Background(), plain(), certificateOnly, nil)
	if err != nil {
		t.Fatal(err)
	}
	state, err := prepared.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	later, err := pdf.ParsePrepared(state, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	tbs := later.ToBeSigned()
	data, hash := tbs.Digest, tbs.Hash
	if hash == 0 {
		data = tbs.Data
	}
	value, err := p.signer.Key.Sign(rand.Reader, data, hash)
	if err != nil {
		t.Fatal(err)
	}
	file := prepared.File()
	out, err := later.Complete(file, value)
	if err != nil {
		t.Fatal(err)
	}
	p.expect(t, out, "Signature1:valid:B-B")
	bad := bytes.Clone(value)
	bad[len(bad)-1] ^= 1
	if _, err := later.Complete(file, bad); !errors.Is(err, onecrypto.ErrTampered) {
		t.Error("bad signature:", err)
	}
	file[20] ^= 1
	if _, err := later.Complete(file, value); !errors.Is(err, pdf.ErrSourceChanged) {
		t.Error("changed file:", err)
	}
	for _, garbage := range []string{"", "{}", `{"version":1}`} {
		if _, err := pdf.ParsePrepared([]byte(garbage), policy.Limits{}); !errors.Is(err, onecrypto.ErrFormat) {
			t.Error(garbage, err)
		}
	}
}

// Document time-stamps alone sign nothing.
func TestTimestampOnly(t *testing.T) {
	p := newParty(t)
	// The signature field of a B-LTA file is taken off the form again.
	file := p.sign(t, plain(), ades.LevelLTA, nil)
	doc, err := onepdf.OpenBytes(file)
	if err != nil {
		t.Fatal(err)
	}
	stamp := doc.Form().Find("Timestamp1").Dict().Ref().Number
	catalog := fmt.Sprintf("<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [%d 0 R] /SigFlags 3 >> >>", stamp)
	res, err := pdf.Verify(context.Background(), update(file, "", map[int]string{1: catalog}), &pdf.VerifyOptions{VerifyOptions: p.trust})
	if !errors.Is(err, pdf.ErrNoSignatures) || res == nil || len(res.Signatures) != 1 || res.AllValid() {
		t.Fatal(res, err)
	}
}

func TestRefusals(t *testing.T) {
	p := newParty(t)
	ctx := context.Background()
	with := func(change func(*pdf.SignOptions)) error {
		o := &pdf.SignOptions{}
		change(o)
		_, err := pdf.Sign(ctx, plain(), p.signer, o)
		return err
	}
	check := func(name string, got, want error) {
		if !errors.Is(got, want) {
			t.Errorf("%s: %v", name, got)
		}
	}
	check("no timestamper", with(func(o *pdf.SignOptions) { o.Level = ades.LevelT }), pdf.ErrNoTimestamper)
	check("no anchors", with(func(o *pdf.SignOptions) { o.Level, o.Timestamper = ades.LevelLT, p.stamps }), pdf.ErrValidationData)
	check("small reserve", with(func(o *pdf.SignOptions) { o.ContentsReserve = 256 }), pdf.ErrNoRoom)
	check("reserve", with(func(o *pdf.SignOptions) { o.ContentsReserve = -1 }), pdf.ErrArgument)
	check("wrong token", with(func(o *pdf.SignOptions) {
		o.Level = ades.LevelT
		o.Timestamper = ades.TimestamperFunc(func(ctx context.Context, h crypto.Hash, d []byte) ([]byte, error) {
			return p.stamps.Timestamp(ctx, h, make([]byte, len(d)))
		})
	}), pdf.ErrTimestamp)
	// A token for other data is.
	if err := with(func(o *pdf.SignOptions) {
		o.Level = ades.LevelT
		o.Timestamper = ades.TimestamperFunc(func(ctx context.Context, h crypto.Hash, d []byte) ([]byte, error) {
			return p.stamps.Timestamp(ctx, h, make([]byte, len(d)))
		})
	}); !errors.Is(err, onecrypto.ErrTampered) {
		t.Error("token for other data:", err)
	}
	// An authority that cannot be reached is not tampering, in any of the ways
	// a time-stamp is asked for.
	down := errors.New("connection refused")
	unreachable := ades.TimestamperFunc(func(context.Context, crypto.Hash, []byte) ([]byte, error) { return nil, down })
	signed, err := pdf.Sign(ctx, plain(), p.signer, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, augmented := pdf.Augment(ctx, signed, ades.LevelT, &pdf.AugmentOptions{Timestamper: unreachable})
	for _, err := range []error{with(func(o *pdf.SignOptions) { o.Level, o.Timestamper = ades.LevelT, unreachable }), augmented} {
		if !errors.Is(err, pdf.ErrTimestamp) || !errors.Is(err, down) || errors.Is(err, onecrypto.ErrTampered) || errors.Is(err, onecrypto.ErrFormat) {
			t.Error("unreachable authority:", err)
		}
	}
	_, err = pdf.Augment(ctx, plain(), ades.LevelT, &pdf.AugmentOptions{Timestamper: p.stamps})
	check("unsigned", err, pdf.ErrUnsupportedFile)
	_, err = pdf.Verify(context.Background(), plain(), nil)
	check("no signatures", err, pdf.ErrNoSignatures)
	_, err = pdf.Verify(context.Background(), []byte("not a PDF"), nil)
	check("not a PDF", err, onecrypto.ErrFormat)
}
