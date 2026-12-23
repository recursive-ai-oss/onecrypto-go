package pdf

// Finding the signatures of a file and the security store.

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onepdf"
)

// ReadOptions says how a file is opened. The zero value, or nil, is fine for a
// file that is not encrypted.
type ReadOptions struct {
	// Password of an encrypted file.
	Password string `json:"-"`
	// MaxSignatures bounds the signatures and document time-stamps of a file.
	// Zero means 64.
	MaxSignatures int
}

// String names the type and nothing in it, so that the password is not printed.
func (ReadOptions) String() string { return "pdf.ReadOptions" }

// GoString is String.
func (o ReadOptions) GoString() string { return o.String() }

// Field is one signed signature field, as the file holds it.
type SignatureField struct {
	// Name is the full name of the field.
	Name      string
	SubFilter string
	// ByteRange is as written: two offsets, each followed by a length.
	ByteRange [4]int64
	// RevisionEnd is the offset at which the signed revision ends.
	RevisionEnd int64
	// Contents is the decoded Contents string with its padding.
	Contents []byte
	// SigningTime is the M entry, the signer's own claim, zero when absent.
	SigningTime time.Time
	// Err is why the signature cannot be relied on, matching [ErrByteRange].
	// The other fields may then be empty.
	Err error

	file []byte
	// object is the number of the signature dictionary, and dict the object
	// that holds it: the same, or the field when the dictionary is direct.
	object int
	// widget is the number of the field, 0 when it is not an object.
	widget int
}

// SignedData returns the bytes the signature covers: the file from its start
// up to the Contents string and from there to the end of the signed revision.
// It fails when Err is set.
func (f *SignatureField) SignedData() (io.Reader, error) {
	if f.Err != nil {
		return nil, f.Err
	}
	r := f.ByteRange
	return io.MultiReader(bytes.NewReader(f.file[r[0]:r[0]+r[1]]), bytes.NewReader(f.file[r[2]:r[2]+r[3]])), nil
}

// DocumentTimestamp reports whether the field holds a document time-stamp.
func (f *SignatureField) DocumentTimestamp() bool {
	return f.SubFilter == ades.SubFilterDocumentTimestamp
}

// reader is an open file and its signatures.
type reader struct {
	*budget
	file   []byte
	opts   ReadOptions
	doc    *onepdf.Document
	fields []*SignatureField
	// view is the one signed revision held at a time, the file up to viewEnd.
	view    *onepdf.Document
	viewEnd int64
}

func (r *reader) open(data []byte, edit bool) (*onepdf.Document, error) {
	options := []onepdf.Option{onepdf.WithLimits(onepdf.Limits{MaxDecodedStream: maxDecoded})}
	if r.opts.Password != "" {
		options = append(options, onepdf.WithPassword(r.opts.Password))
	}
	if edit {
		options = append(options, onepdf.WithEditing())
	}
	doc, err := onepdf.OpenBytesContext(r.ctx, data, options...)
	return doc, fromPDF(err)
}

func openReader(b *budget, file []byte, opts *ReadOptions) (*reader, error) {
	r := &reader{budget: b, file: file}
	if opts != nil {
		r.opts = *opts
	}
	if r.opts.MaxSignatures <= 0 {
		r.opts.MaxSignatures = 64
	}
	var err error
	if r.doc, err = r.open(file, false); err != nil {
		return nil, err
	}
	signed, err := r.signatureFields(r.opts.MaxSignatures)
	if err != nil {
		return nil, err
	}
	for _, s := range signed {
		// Each is read through its whole Contents string.
		if !r.charge(1 + len(s.value.Keys())) {
			break
		}
		r.fields = append(r.fields, r.read(s))
		if err := r.ctx.Err(); err != nil {
			return nil, err
		}
	}
	r.view = nil
	if r.err != nil {
		return nil, r.err
	}
	// In the order they were made.
	slices.SortStableFunc(r.fields, func(a, b *SignatureField) int { return cmp.Compare(a.RevisionEnd, b.RevisionEnd) })
	return r, nil
}

// signedField is a signature field with a value.
type signedField struct {
	name string
	// field is the field dictionary and value its V.
	field, value *onepdf.Dict
}

func (r *reader) signatureFields(max int) ([]signedField, error) {
	form := r.doc.Form()
	if form == nil {
		return nil, nil
	}
	var out []signedField
	for f := range form.All() {
		if !r.step() {
			return nil, r.err
		}
		if f.Kind() != onepdf.FieldSignature {
			continue
		}
		v, ok := f.RawValue().(*onepdf.Dict)
		if !ok {
			continue
		}
		if len(out) == max {
			return nil, fmt.Errorf("pdf: more than %d signatures: %w", max, onecrypto.ErrLimit)
		}
		out = append(out, signedField{f.FullName(), f.Dict(), v})
	}
	return out, nil
}

func unreliable(why string) error { return fmt.Errorf("%w: %s", ErrByteRange, why) }

func byteRange(dict *onepdf.Dict) (out [4]int64, ok bool) {
	a, isArray := dict.Raw("ByteRange").(*onepdf.Array)
	if !isArray || a.Len() != 4 {
		return out, false
	}
	for i := range out {
		n, isInt := a.Raw(i).(onepdf.Int)
		if !isInt || n < 0 {
			return out, false
		}
		out[i] = int64(n)
	}
	return out, true
}

// read checks the layout of one signature. Every value comes from the signed
// revision, parsed from the signed bytes alone, so that nothing added later can
// change what is read.
func (r *reader) read(s signedField) *SignatureField {
	f := &SignatureField{Name: s.name, file: r.file}
	describe := func(d *onepdf.Dict) {
		sub, _ := d.Name("SubFilter")
		f.SubFilter = string(sub)
		if m, ok := d.Text("M"); ok {
			f.SigningTime = parseDate(string(m))
		}
	}
	describe(s.value)
	br, ok := byteRange(s.value)
	if !ok {
		f.Err = unreliable("ByteRange is not four numbers")
		return f
	}
	f.ByteRange = br
	size := int64(len(r.file))
	// ISO 32000-2 12.8.1: the range is the whole revision but for Contents.
	switch {
	case br[0] != 0:
		f.Err = unreliable("ByteRange does not start at the beginning of the file")
	case br[1] > size || br[2] > size || br[3] > size-br[2]:
		f.Err = unreliable("ByteRange reaches beyond the file")
	case br[2] < br[1]+2:
		f.Err = unreliable("the parts of ByteRange overlap or leave no gap")
	}
	if f.Err != nil {
		return f
	}
	end := br[2] + br[3]
	f.RevisionEnd = end
	if !bytes.HasSuffix(bytes.TrimRight(r.file[:end], "\r\n \t\x00\f"), []byte("%%EOF")) {
		f.Err = unreliable("ByteRange does not end at the end of a revision")
		return f
	}
	signed, err := r.revision(end)
	if err != nil {
		f.Err = fmt.Errorf("%w: the signed revision cannot be read: %w", ErrByteRange, err)
		return f
	}
	form := signed.Form()
	if form == nil {
		f.Err = unreliable("the signed revision has no form")
		return f
	}
	field := form.Find(s.name)
	if field == nil || field.Kind() != onepdf.FieldSignature {
		f.Err = unreliable("the signed revision has no such signature field")
		return f
	}
	value, ok := field.RawValue().(*onepdf.Dict)
	if !ok {
		f.Err = unreliable("the field was not signed in the signed revision")
		return f
	}
	if signedRange, ok := byteRange(value); !ok || signedRange != br {
		f.Err = unreliable("the signature dictionary was replaced after signing")
		return f
	}
	describe(value)

	// Where the Contents string of this very dictionary stands.
	sc := &scanner{b: r.file[:end]}
	holder := field.Dict().Raw("V")
	ref, indirect := holder.(onepdf.Ref)
	if !indirect {
		ref = field.Dict().Ref()
	}
	entry, known := signed.XRef(ref.Number)
	if !known || entry.Kind != onepdf.EntryInUse || !sc.objectDict(int(entry.Offset), ref.Number) {
		f.Err = unreliable("the signature dictionary is not a plain object of the file")
		return f
	}
	f.object, f.widget = ref.Number, field.Dict().Ref().Number
	if !indirect {
		start, _, ok := sc.entry("V")
		if !ok {
			f.Err = unreliable("the signature dictionary cannot be found")
			return f
		}
		sc.p = start
	}
	dictStart := sc.p
	start, stop, ok := sc.entry("Contents")
	if !r.charge((sc.p-dictStart)/readBytes + int((br[2]-br[1])/contentsBytes)) {
		return f
	}
	if !ok || int64(start) != br[1] || int64(stop) != br[2] {
		f.Err = unreliable("the gap of ByteRange is not the Contents string of the signature")
		return f
	}
	sc.p = dictStart
	if _, _, ok := sc.entry("ByteRange"); !ok {
		f.Err = unreliable("the signature dictionary has ByteRange twice")
		return f
	}
	if f.Contents, ok = hexString(r.file[br[1]:br[2]]); !ok {
		f.Err = unreliable("Contents is not a hexadecimal string")
		return f
	}
	if !signed.Encrypted() {
		if parsed, ok := value.Raw("Contents").(onepdf.String); !ok || string(parsed) != string(f.Contents) {
			f.Err = unreliable("Contents is read in two ways")
		}
	}
	return f
}

// revision opens the file as it ended at end. One revision is held at a time:
// asking for another drops it. Each opening is charged by the size of what is
// parsed.
func (r *reader) revision(end int64) (*onepdf.Document, error) {
	if r.view != nil && r.viewEnd == end {
		return r.view, nil
	}
	r.view = nil
	if !r.charge(int(end / readBytes)) {
		return nil, r.err
	}
	d := r.doc
	if end != int64(len(r.file)) {
		var err error
		if d, err = r.open(r.file[:end], false); err != nil {
			return nil, err
		}
	}
	for range lastRevision(d).Objects() {
		if !r.charge(entryCost) {
			return nil, r.err
		}
	}
	r.view, r.viewEnd = d, end
	return d, nil
}

// parseDate reads a PDF date string (ISO 32000-2 section 7.9.4), zero when it
// is not one.
func parseDate(s string) time.Time {
	s = strings.ReplaceAll(strings.TrimPrefix(s, "D:"), "'", "")
	if i := strings.IndexByte(s, 'Z'); i >= 0 {
		s = s[:i+1]
	}
	for _, layout := range []string{"20060102150405Z0700", "20060102150405"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

// SignatureFields returns the signed signature fields of a file in the order they
// were made, without verifying anything.
//
// The file is parsed once for each signed revision. That work is bounded as
// with [ChangeOptions.MaxSteps] left at zero, and a file over it is an error
// matching onecrypto.ErrLimit. ctx stops the work between its steps.
func SignatureFields(ctx context.Context, file []byte, opts *ReadOptions) (fields []*SignatureField, err error) {
	defer guard(&err)
	r, err := openReader(newBudget(ctx, 0), file, opts)
	if err != nil {
		return nil, err
	}
	return r.fields, nil
}

// Bounds on what is taken from a security store.
const (
	maxStoreItems = 4096
	maxStoreBytes = 256 << 20
)

// readStore returns the validation data of the newest document security store
// (EN 319 142-1 section 5.4). The first entry that cannot be read, or that is
// over the bounds, ends the reading. Each list then ends in an empty entry,
// which the verifier treats as data it could not read.
func readStore(b *budget, doc *onepdf.Document) (store ades.PDFStore, present bool) {
	dss := doc.Catalog().Dict("DSS")
	if dss == nil {
		return store, false
	}
	seen := map[int]bool{}
	total, count, over := 0, 0, false
	// An array that several entries name is taken once.
	taken := map[onepdf.Ref]bool{}
	stop := func() {
		over = true
		for _, list := range []*[][]byte{&store.Certificates, &store.CRLs, &store.OCSPResponses} {
			*list = append(*list, []byte{})
		}
	}
	take := func(to *[][]byte, d *onepdf.Dict, key string) {
		if over || !b.charge(1) {
			return
		}
		if ref, ok := d.Raw(key).(onepdf.Ref); ok {
			if taken[ref] {
				return
			}
			taken[ref] = true
		}
		items := d.Array(key)
		if items == nil {
			return
		}
		for i := range items.Len() {
			if !b.charge(1) {
				return
			}
			if ref, ok := items.Raw(i).(onepdf.Ref); ok {
				if seen[ref.Number] {
					continue
				}
				seen[ref.Number] = true
			}
			if count++; count > maxStoreItems || total > maxStoreBytes {
				stop()
				return
			}
			var data []byte
			s, ok := items.Get(i).(*onepdf.Stream)
			if ok {
				data, ok = b.decode(s)
			}
			if !ok {
				stop()
				return
			}
			total += len(data)
			*to = append(*to, data)
		}
	}
	take(&store.Certificates, dss, "Certs")
	take(&store.CRLs, dss, "CRLs")
	take(&store.OCSPResponses, dss, "OCSPs")
	if vri := dss.Dict("VRI"); vri != nil {
		for i, k := range vri.Keys() {
			if over || !b.charge(1) {
				break
			}
			if i == maxStoreItems {
				stop()
				break
			}
			if d := vri.Dict(k); d != nil {
				take(&store.Certificates, d, "Cert")
				take(&store.CRLs, d, "CRL")
				take(&store.OCSPResponses, d, "OCSP")
			}
		}
	}
	return store, true
}
