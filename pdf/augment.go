package pdf

// Raising the signatures of a file to a level (EN 319 142-1 sections 5.4 and
// 6): a signature time-stamp goes into Contents, validation data into the
// document security store, and a document time-stamp after them.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onepdf"
)

// AugmentOptions says how to raise signatures to a level.
type AugmentOptions struct {
	// Timestamper is needed to add a time-stamp: a signature time-stamp where
	// one is missing, and the document time-stamp of B-LTA.
	Timestamper ades.Timestamper
	// TimestampHash is the hash of the time-stamp requests. Zero means
	// SHA-256.
	TimestampHash crypto.Hash
	// Validation holds the trust anchors, certificates and revocation data.
	// B-LT and above need Roots and revocation data for every certificate
	// below them. AllowUnknownRevocation is ignored.
	Validation ades.VerifyOptions
	// Password of an encrypted file.
	Password string `json:"-"`
	// ChangeOptions says which changes made after the signatures of the file
	// are accepted, as for [Verify]. From B-LT up every signature must be
	// valid under it.
	ChangeOptions
}

// String names the type and nothing in it, so that the password is not printed.
func (AugmentOptions) String() string { return "pdf.AugmentOptions" }

// GoString is String.
func (o AugmentOptions) GoString() string { return o.String() }

var oidSignatureTimestamp = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 14}

// Augment raises the signatures of a file to B-T, B-LT or B-LTA and returns the
// new file. What a level already has is left as it is, except that B-LTA always
// appends a further document time-stamp: on a B-LTA file that renews it.
//
// Below B-LT only the signature time-stamps are added. For B-LT and above every
// signature of the file must be valid; when one is not, or revocation data is
// missing, the error matches [ErrValidationData].
//
// ctx is passed to the Timestamper.
func Augment(ctx context.Context, file []byte, level ades.Level, opts *AugmentOptions) (out []byte, err error) {
	defer guard(&err)
	var o AugmentOptions
	if opts != nil {
		o = *opts
	}
	switch {
	case level < ades.LevelT || level > ades.LevelLTA:
		return nil, fmt.Errorf("%w: signatures are raised to B-T, B-LT or B-LTA", ErrArgument)
	case level == ades.LevelLTA && o.Timestamper == nil:
		return nil, ErrNoTimestamper
	case level > ades.LevelT && len(o.Validation.Roots) == 0 && len(o.Validation.PKIXRoots) == 0 && o.Validation.TrustedLists == nil:
		return nil, ErrValidationData
	}
	return augment(ctx, file, level, &o, "")
}

// augment raises the signature of the field only, or all of them when only is
// empty.
func augment(ctx context.Context, file []byte, level ades.Level, o *AugmentOptions, only string) ([]byte, error) {
	read := &ReadOptions{Password: o.Password, MaxSignatures: o.Validation.Limits.MaxSignatures}
	b := newBudget(ctx, o.MaxSteps)
	r, err := openReader(b, file, read)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(r.fields, func(f *SignatureField) bool { return !f.DocumentTimestamp() }) {
		return nil, fmt.Errorf("%w: it has no signature", ErrUnsupportedFile)
	}
	file, err = addSignatureTimestamps(ctx, r, level, o, only)
	if err != nil {
		return nil, err
	}
	if level == ades.LevelT {
		return file, nil
	}

	verifyOpts := &VerifyOptions{VerifyOptions: o.Validation, Password: o.Password, ChangeOptions: o.ChangeOptions}
	verifyOpts.AllowUnknownRevocation = false
	v, err := verify(b, file, verifyOpts)
	if err != nil {
		return nil, err
	}
	store, err := validationData(v, only)
	if err != nil {
		return nil, err
	}
	if file, err = addStore(ctx, v.reader, store); err != nil {
		return nil, err
	}
	if level == ades.LevelLT {
		return file, nil
	}
	out, field, err := addDocumentTimestamp(ctx, file, o)
	if err != nil {
		return nil, err
	}
	// The new time-stamp is held to what any other one is.
	after, err := verify(b, out, verifyOpts)
	if err != nil {
		return nil, err
	}
	for _, s := range after.result.Signatures {
		if s.Field == field && !s.Valid() {
			return nil, fmt.Errorf("%w: the document time-stamp does not verify: %w", ErrTimestamp, s.Err)
		}
	}
	return out, nil
}

// addSignatureTimestamps writes a signature time-stamp into the Contents of
// each signature that has none and is not covered by a document time-stamp.
func addSignatureTimestamps(ctx context.Context, r *reader, level ades.Level, o *AugmentOptions, only string) ([]byte, error) {
	file, copied := r.file, false
	for i, f := range r.fields {
		if f.DocumentTimestamp() || only != "" && f.Name != only {
			continue
		}
		if f.Err != nil {
			return nil, f.Err
		}
		message, stamped, err := signatureTimestamped(f.Contents, o)
		if err != nil {
			return nil, err
		}
		later := r.fields[i+1:]
		if stamped || slices.ContainsFunc(later, func(g *SignatureField) bool {
			return g.DocumentTimestamp() && g.Err == nil && g.RevisionEnd > f.RevisionEnd
		}) {
			continue
		}
		// Contents is outside this signature but inside every later one.
		if slices.ContainsFunc(r.fields, func(g *SignatureField) bool { return g != f && g.RevisionEnd >= f.ByteRange[2] }) {
			return nil, fmt.Errorf("%w: a later signature covers the one to be time-stamped", ErrUnsupportedFile)
		}
		if o.Timestamper == nil {
			return nil, ErrNoTimestamper
		}
		stamp := &ades.CAdESOptions{Timestamper: o.Timestamper, TimestampHash: o.TimestampHash, Policy: o.Validation.Policy}
		if level == ades.LevelT {
			// Above B-T the authority is judged with the validation data.
			validation := o.Validation
			stamp.Validation = &validation
		}
		out, err := timestamp(ctx, message, stamp)
		if err != nil {
			return nil, err
		}
		if !copied {
			file, copied = bytes.Clone(file), true
		}
		if err := fill(file, f.ByteRange[1], f.ByteRange[2], out); err != nil {
			return nil, err
		}
	}
	return file, nil
}

// signatureTimestamped reports whether Contents holds a signature time-stamp.
func signatureTimestamped(contents []byte, o *AugmentOptions) ([]byte, bool, error) {
	v, _, err := der.Parse(contents)
	if err != nil {
		return nil, false, err
	}
	p := o.Validation.Policy
	if p == nil {
		p = policy.Standard()
	}
	sd, err := cms.ParseSignedData(v.Raw, p.Limits)
	if err != nil {
		return nil, false, err
	}
	if len(sd.Signers) != 1 {
		return nil, false, fmt.Errorf("%w: a signature does not have one signer", ErrUnsupportedFile)
	}
	_, ok := sd.Signers[0].UnsignedAttribute(oidSignatureTimestamp)
	return v.Raw, ok, nil
}

// validationData collects what the store must hold.
func validationData(v *verification, only string) (ades.PDFStore, error) {
	refused := func(err error) (ades.PDFStore, error) {
		if errors.Is(err, ErrValidationData) {
			return ades.PDFStore{}, err
		}
		return ades.PDFStore{}, fmt.Errorf("%w: %w", ErrValidationData, err)
	}
	if only != "" {
		// A new signature is collected on its own: what else the file holds is
		// not the business of its signer.
		var fields []*SignatureField
		for _, f := range v.reader.fields {
			if f.Name == only {
				fields = append(fields, f)
			}
		}
		given, _ := judged(fields)
		store, _ := readStore(v.reader.budget, v.reader.doc)
		if err := v.reader.err; err != nil {
			return ades.PDFStore{}, err
		}
		inner, err := ades.VerifyPAdES(given, store, &v.options)
		if err != nil {
			return refused(err)
		}
		out, err := inner.ValidationData()
		if err != nil {
			return refused(err)
		}
		return out, nil
	}
	if err := v.verdict(); err != nil {
		return refused(err)
	}
	out, err := v.inner.ValidationData()
	if err != nil {
		return refused(err)
	}
	return out, nil
}

// addStore appends an incremental update that adds what the security store
// lacks, keeping what it holds (EN 319 142-1 section 5.4.2.2).
func addStore(ctx context.Context, r *reader, data ades.PDFStore) ([]byte, error) {
	held, _ := readStore(r.budget, r.doc)
	if r.err != nil {
		return nil, r.err
	}
	seen := map[[32]byte]bool{}
	for _, list := range [][][]byte{held.Certificates, held.CRLs, held.OCSPResponses} {
		for _, b := range list {
			seen[sha256.Sum256(b)] = true
		}
	}
	fresh := func(list [][]byte) [][]byte {
		var out [][]byte
		for _, b := range list {
			if s := sha256.Sum256(b); !seen[s] {
				seen[s] = true
				out = append(out, b)
			}
		}
		return out
	}
	lists := []struct {
		key   string
		items [][]byte
	}{{"Certs", fresh(data.Certificates)}, {"CRLs", fresh(data.CRLs)}, {"OCSPs", fresh(data.OCSPResponses)}}
	if len(lists[0].items)+len(lists[1].items)+len(lists[2].items) == 0 {
		return r.file, nil
	}
	doc, err := r.open(r.file, true)
	if err != nil {
		return nil, err
	}
	catalog := doc.Catalog()
	dss := catalog.Dict("DSS")
	if dss == nil {
		if err := catalog.Set("DSS", onepdf.NewDict()); err != nil {
			return nil, fromPDF(err)
		}
		dss = catalog.Dict("DSS")
	}
	for _, l := range lists {
		if len(l.items) == 0 {
			continue
		}
		var refs []onepdf.Object
		for _, b := range l.items {
			ref, err := doc.AddObject(onepdf.NewStream(onepdf.NewDict(), b))
			if err != nil {
				return nil, fromPDF(err)
			}
			refs = append(refs, ref)
		}
		if a := dss.Array(l.key); a != nil {
			err = a.Append(refs...)
		} else {
			err = dss.Set(l.key, onepdf.NewArray(refs...))
		}
		if err != nil {
			return nil, fromPDF(err)
		}
	}
	if err := declareExtension(doc, 2); err != nil {
		return nil, fromPDF(err)
	}
	var out bytes.Buffer
	if err := doc.SaveIncrementalContext(ctx, &out); err != nil {
		return nil, fromPDF(err)
	}
	return out.Bytes(), nil
}

// declareExtension adds the ESIC extension to a file older than PDF 2.0
// (EN 319 142-1 section 5.6).
func declareExtension(doc *onepdf.Document, level int) error {
	if v := doc.Version().String(); v >= "2" {
		return nil
	}
	catalog := doc.Catalog()
	ext := catalog.Dict("Extensions")
	if ext == nil {
		if err := catalog.Set("Extensions", onepdf.NewDict()); err != nil {
			return err
		}
		ext = catalog.Dict("Extensions")
	}
	if ext.Has("ESIC") {
		return nil
	}
	d := onepdf.NewDict()
	for _, err := range []error{d.Set("BaseVersion", onepdf.Name("1.7")), d.Set("ExtensionLevel", onepdf.Int(level))} {
		if err != nil {
			return err
		}
	}
	return ext.Set("ESIC", d)
}

const (
	timestampReserve = 16 << 10
	rangePlaceholder = "[0 1000000001 1000000002 1000000003]"
)

// addDocumentTimestamp appends a document time-stamp (ISO 32000-2 12.8.5) and
// returns the name of its field.
func addDocumentTimestamp(ctx context.Context, file []byte, o *AugmentOptions) ([]byte, string, error) {
	hash := o.TimestampHash
	if hash == 0 {
		hash = crypto.SHA256
	}
	if hash != crypto.SHA256 && hash != crypto.SHA384 && hash != crypto.SHA512 {
		return nil, "", fmt.Errorf("%w: time-stamps are asked for with SHA-256, SHA-384 or SHA-512", ErrArgument)
	}
	r := &reader{budget: newBudget(ctx, o.MaxSteps), opts: ReadOptions{Password: o.Password}}
	doc, err := r.open(file, true)
	if err != nil {
		return nil, "", err
	}
	if doc.PageCount() == 0 {
		return nil, "", fmt.Errorf("%w: it has no page", ErrUnsupportedFile)
	}
	page, err := doc.Page(0)
	if err != nil {
		return nil, "", fromPDF(err)
	}
	name := ""
	for i := 1; name == "" && i <= 4096; i++ {
		n := "Timestamp" + strconv.Itoa(i)
		if doc.Form() == nil || doc.Form().Find(n) == nil {
			name = n
		}
	}
	if name == "" {
		return nil, "", fmt.Errorf("%w: it has too many time-stamps", ErrUnsupportedFile)
	}
	var fail error
	set := func(d *onepdf.Dict, key string, v onepdf.Object) {
		if fail == nil {
			fail = d.Set(key, v)
		}
	}
	add := func(v onepdf.Object) onepdf.Ref {
		ref, err := doc.AddObject(v)
		if fail == nil {
			fail = err
		}
		return ref
	}
	appendTo := func(d *onepdf.Dict, key string, v onepdf.Object) {
		if a := d.Array(key); a != nil {
			if fail == nil {
				fail = a.Append(v)
			}
		} else {
			set(d, key, onepdf.NewArray(v))
		}
	}

	value := onepdf.NewDict()
	set(value, "Type", onepdf.Name("DocTimeStamp"))
	set(value, "Filter", onepdf.Name("Adobe.PPKLite"))
	set(value, "SubFilter", onepdf.Name(ades.SubFilterDocumentTimestamp))
	set(value, "ByteRange", onepdf.NewArray(onepdf.Int(0), onepdf.Int(1000000001), onepdf.Int(1000000002), onepdf.Int(1000000003)))
	set(value, "Contents", onepdf.String(make([]byte, timestampReserve)))
	widget := onepdf.NewDict()
	set(widget, "Type", onepdf.Name("Annot"))
	set(widget, "Subtype", onepdf.Name("Widget"))
	set(widget, "FT", onepdf.Name("Sig"))
	set(widget, "T", onepdf.TextString(name))
	set(widget, "F", onepdf.Int(132))
	set(widget, "Rect", onepdf.NewArray(onepdf.Int(0), onepdf.Int(0), onepdf.Int(0), onepdf.Int(0)))
	set(widget, "P", page.Ref())
	set(widget, "V", add(value))
	field := add(widget)
	if fail != nil {
		return nil, "", fromPDF(fail)
	}
	appendTo(page.Dict(), "Annots", field)
	catalog := doc.Catalog()
	form := catalog.Dict("AcroForm")
	if form == nil {
		set(catalog, "AcroForm", onepdf.NewDict())
		form = catalog.Dict("AcroForm")
	}
	if form == nil {
		return nil, "", fmt.Errorf("%w: it has no usable form", ErrUnsupportedFile)
	}
	appendTo(form, "Fields", field)
	set(form, "SigFlags", onepdf.Int(form.IntOr("SigFlags", 0)|3))
	if fail == nil {
		fail = declareExtension(doc, 1)
	}
	if fail != nil {
		return nil, "", fromPDF(fail)
	}
	var buf bytes.Buffer
	if err := doc.SaveIncrementalContext(ctx, &buf); err != nil {
		return nil, "", fromPDF(err)
	}

	// Put the real byte range where the placeholder stands, in the new update.
	out := buf.Bytes()
	if len(out) < len(file) {
		return nil, "", fmt.Errorf("%w: the update could not be written", ErrUnsupportedFile)
	}
	tail := out[len(file):]
	hole := append(append([]byte{'<'}, bytes.Repeat([]byte{'0'}, 2*timestampReserve)...), '>')
	at, rangeAt := bytes.Index(tail, hole), bytes.Index(tail, []byte(rangePlaceholder))
	if at < 0 || rangeAt < 0 || bytes.LastIndex(tail, hole) != at || bytes.LastIndex(tail, []byte(rangePlaceholder)) != rangeAt {
		return nil, "", fmt.Errorf("%w: the placeholders of the update were not found", ErrUnsupportedFile)
	}
	start := int64(len(file) + at)
	end := start + int64(len(hole))
	numbers := fmt.Sprintf("[0 %-10d %-10d %-10d]", start, end, int64(len(out))-end)
	if len(numbers) != len(rangePlaceholder) {
		return nil, "", fmt.Errorf("%w: the file is too large", ErrUnsupportedFile)
	}
	copy(tail[rangeAt:], numbers)

	var digest []byte
	covered := slices.Concat(out[:start], out[end:])
	switch hash {
	case crypto.SHA256:
		s := sha256.Sum256(covered)
		digest = s[:]
	case crypto.SHA384:
		s := sha512.Sum384(covered)
		digest = s[:]
	default:
		s := sha512.Sum512(covered)
		digest = s[:]
	}
	token, err := o.Timestamper.Timestamp(ctx, hash, digest)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %w", ErrTimestamp, err)
	}
	v, rest, err := der.Parse(token)
	if err != nil || len(rest) != 0 {
		return nil, "", fmt.Errorf("%w: the token is not one DER value: %w", ErrTimestamp, onecrypto.ErrFormat)
	}
	if err := fill(out, start, end, v.Raw); err != nil {
		return nil, "", err
	}
	return out, name, nil
}
