package pdf

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"

	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/pkix/validate"
	"recursiveai.org/go/onepdf/sign"
)

// VerifyOptions holds what to trust and what to require. The zero value trusts
// nothing, so that no signature is valid without Roots or TrustedLists, and
// requires the revocation status of every certificate to be known. Of the
// changes made after a signature, it accepts only those that cannot alter what
// a page shows; [ChangeOptions] names the others.
type VerifyOptions struct {
	ades.VerifyOptions
	ChangeOptions
	// Password of an encrypted file.
	Password string `json:"-"`
	// SkipChangeAnalysis does not compare later revisions with the signed
	// ones. A signature followed by further data is then not valid, since
	// nothing can be said about what was changed.
	SkipChangeAnalysis bool
}

// String names the type and nothing in it, so that the password is not printed.
func (VerifyOptions) String() string { return "pdf.VerifyOptions" }

// GoString is String.
func (o VerifyOptions) GoString() string { return o.String() }

// Signature is what was found out about one signature or document time-stamp.
// The embedded Outcome is the verdict: a file changed in a way the signature
// does not permit is never TotalPassed.
//
// A valid signature does not say that a page still looks as it did: a later
// visible signature of a signer the caller trusts is permitted anywhere on it,
// and so can cover it. Such a change is in Changes, with Visible set.
type Signature struct {
	ades.PAdESSignature
	ByteRange [4]int64
	// RevisionEnd is the offset at which the signed revision ends.
	RevisionEnd int64
	// Uncovered is the number of bytes of the file beyond the signed revision,
	// or the length of the file when the ByteRange cannot be relied on.
	Uncovered int64
	// LaterRevisions is set when those bytes are more than white space: the
	// signature does not cover the whole file.
	LaterRevisions bool
	// Changes lists what was changed after the signed revision, accepted or
	// not. Under [ChangeOptions.AllowUncheckedVisibleContent] show a person
	// those with Unchecked set.
	Changes []Change
	// DisallowedChanges is set when one of the changes is not permitted. A
	// visible signature added later whose revocation status is all that is not
	// known is listed as not allowed without setting it: nothing is known to be
	// forbidden, and the error matches validate.ErrRevocationUnknown.
	DisallowedChanges bool
}

// Valid reports whether the signature verifies, its signer is trusted and the
// file was not changed against it.
func (s *Signature) Valid() bool { return s.Indication == ades.TotalPassed }

// CoversDocument reports whether the signature covers the file to its end.
func (s *Signature) CoversDocument() bool {
	return s.RevisionEnd > 0 && !s.LaterRevisions && !errors.Is(s.Err, ErrByteRange)
}

// Store counts the entries of the document security store.
type Store struct {
	Present                           bool
	Certificates, CRLs, OCSPResponses int
}

// Result is the outcome of verifying a file.
type Result struct {
	// Signatures are in the order they were made.
	Signatures []*Signature
	Store      Store
}

// signed reports whether the file has a signature besides document
// time-stamps, which alone sign nothing.
func (r *Result) signed() bool {
	return r != nil && slices.ContainsFunc(r.Signatures, func(s *Signature) bool { return !s.DocumentTimestamp })
}

// AllValid reports whether the file has a signature and each signature and
// document time-stamp is valid.
func (r *Result) AllValid() bool {
	return r.signed() && !slices.ContainsFunc(r.Signatures, func(s *Signature) bool { return !s.Valid() })
}

// Report returns the outcome as an ETSI TS 119 102-2 validation report.
func (r *Result) Report() ([]byte, error) {
	var all ades.PAdESResult
	if r != nil {
		for _, s := range r.Signatures {
			all.Signatures = append(all.Signatures, &s.PAdESSignature)
		}
	}
	return all.Report()
}

// Verify verifies the signatures and document time-stamps of a PDF file.
//
// The error is nil only when there is at least one signature and each entry is
// valid. A file without a signature, even one with document time-stamps, is
// [ErrNoSignatures]. The error of the file and that of a signature match
// validate.ErrRevocationUnknown only when a revocation status is all that is
// missing: any other fault, such as a change that is not permitted, takes its
// place. The result is returned with the error whenever the file
// could be read.
//
// What follows a signature is compared twice, by this package and by onepdf,
// and is accepted only when both accept it. onepdf bounds its comparison of all
// the signatures of the call by a limit of its own; a signature that goes over
// that one is not valid.
//
// ctx stops the work between its steps, with the error of ctx and no result.
// The work of reading and comparing the file is bounded by
// [ChangeOptions.MaxSteps], and a file over it is an error matching
// onecrypto.ErrLimit, with no result.
func Verify(ctx context.Context, file []byte, opts *VerifyOptions) (result *Result, err error) {
	defer guard(&err)
	var o VerifyOptions
	if opts != nil {
		o = *opts
	}
	v, err := verify(newBudget(ctx, o.MaxSteps), file, &o)
	if err != nil {
		return nil, err
	}
	return v.result, v.verdict()
}

// verification is a verified file, with what augmentation needs of it.
type verification struct {
	reader  *reader
	result  *Result
	options ades.VerifyOptions
	// inner is what package ades found about the signatures it was given.
	inner *ades.PAdESResult
}

func (v *verification) verdict() error {
	if !v.result.signed() {
		return ErrNoSignatures
	}
	// The first error, except that one which only misses a revocation status
	// gives way to any other.
	var kept error
	for _, s := range v.result.Signatures {
		if !s.Valid() && (kept == nil || unchecked(kept) && !unchecked(s.Err)) {
			kept = s.Err
		}
	}
	return kept
}

// unchecked reports whether err says that a revocation status is all that is
// missing.
func unchecked(err error) bool { return errors.Is(err, validate.ErrRevocationUnknown) }

// judged returns the signatures whose layout can be relied on, as package ades
// takes them, and their positions.
func judged(fields []*SignatureField) (given []ades.PDFSignature, at []int) {
	for i, f := range fields {
		content, err := f.SignedData()
		if err != nil {
			continue
		}
		given = append(given, ades.PDFSignature{
			Field: f.Name, SubFilter: f.SubFilter, Contents: f.Contents, SignedContent: content,
			RevisionEnd: f.RevisionEnd, SigningTime: f.SigningTime,
		})
		at = append(at, i)
	}
	return given, at
}

func verify(b *budget, file []byte, opts *VerifyOptions) (*verification, error) {
	o := *opts
	r, err := openReader(b, file, &ReadOptions{Password: o.Password, MaxSignatures: o.Limits.MaxSignatures})
	if err != nil {
		return nil, err
	}
	v := &verification{reader: r, options: o.VerifyOptions, result: &Result{Signatures: make([]*Signature, len(r.fields))}}
	store, present := readStore(b, r.doc)
	if b.err != nil {
		return nil, b.err
	}
	v.result.Store = Store{present, len(store.Certificates), len(store.CRLs), len(store.OCSPResponses)}

	// The signed revisions are compared first, newest first, so that a file
	// over the budget is refused before the more expensive work. Each is
	// dropped once it has been compared.
	found := make([]comparison, len(r.fields))
	for i := len(r.fields) - 1; i >= 0 && !o.SkipChangeAnalysis; i-- {
		f := r.fields[i]
		if f.Err != nil || blank(file[f.RevisionEnd:]) {
			continue
		}
		if found[i].changes, found[i].refused, err = r.changes(o.ChangeOptions, f); err != nil {
			return nil, err
		}
	}
	r.view = nil

	given, at := judged(r.fields)
	var later *sign.Report
	if len(given) > 0 {
		inner, err := ades.VerifyPAdES(given, store, &o.VerifyOptions)
		if inner == nil {
			return nil, err
		}
		// The verification of the signatures themselves cannot be stopped
		// part way.
		if err := b.ctx.Err(); err != nil {
			return nil, err
		}
		v.inner = inner
		if later, err = r.compare(opts, inner); err != nil {
			return nil, err
		}
		for j, s := range inner.Signatures {
			var reason *ades.VerifyError
			if errors.As(s.Err, &reason) {
				reason.Signature = at[j]
			}
			v.result.Signatures[at[j]] = &Signature{PAdESSignature: *s}
		}
	}
	for i, f := range r.fields {
		s := v.result.Signatures[i]
		if s == nil {
			s = &Signature{PAdESSignature: ades.PAdESSignature{
				Field: f.Name, SubFilter: f.SubFilter, DocumentTimestamp: f.DocumentTimestamp(),
			}}
			s.fail(i, ades.TotalFailed, ades.FormatFailure, f.Err)
			v.result.Signatures[i] = s
		}
		s.ByteRange, s.RevisionEnd = f.ByteRange, f.RevisionEnd
	}

	// Later signatures first: what an earlier one permits depends on them.
	// From signature dictionary to the field it was verified in.
	// unknown is the same for those that only miss a revocation status.
	passed, unknown := map[int]int{}, map[int]int{}
	for i := len(r.fields) - 1; i >= 0; i-- {
		f, s := r.fields[i], v.result.Signatures[i]
		if f.Err != nil {
			// Nothing of the file is known to be covered.
			s.Uncovered = int64(len(file))
			continue
		}
		s.Uncovered = int64(len(file)) - f.RevisionEnd
		s.LaterRevisions = !blank(file[f.RevisionEnd:])
		if s.LaterRevisions {
			if o.SkipChangeAnalysis {
				s.fail(i, ades.Indeterminate, ades.SigConstraintsFailure, fmt.Errorf("%w: later revisions were not analysed", ErrModified))
			} else {
				refused, pending := settle(found[i], s, passed, unknown)
				if refused != nil {
					s.DisallowedChanges = true
					s.fail(i, ades.Indeterminate, ades.SigConstraintsFailure, fmt.Errorf("%w: %s", ErrModified, refused.Description))
				} else if pending != nil {
					s.fail(i, ades.Indeterminate, ades.RevocationDataNotYetObtained, fmt.Errorf("%w: %s", validate.ErrRevocationUnknown, pending.Description))
				}
			}
		}
		if later != nil {
			r.judgeLater(s, i, f, later)
		}
		if s.Valid() {
			passed[f.object] = f.widget
		} else if unchecked(s.Err) {
			unknown[f.object] = f.widget
		}
	}
	if b.err != nil {
		return nil, b.err
	}
	return v, nil
}

// fail records that the signature did not pass. A verdict already against it is
// kept, unless all it says is that a revocation status is missing and err says
// more.
func (s *Signature) fail(i int, indication ades.Indication, sub ades.SubIndication, err error) {
	if s.Err != nil && (!unchecked(s.Err) || unchecked(err)) {
		return
	}
	// The qualification was for a signature that passed.
	if s.Qualification != "" {
		s.Qualification = ades.QualificationIndeterminate
	}
	s.Indication, s.SubIndication = indication, sub
	s.Err = &ades.VerifyError{Signature: i, Indication: indication, SubIndication: sub, Err: err}
}

func blank(b []byte) bool {
	return len(bytes.TrimLeft(b, "\r\n \t\x00\f")) == 0
}

// comparison is what changed after one signed revision, and the first change
// its signature does not permit.
type comparison struct {
	changes []Change
	refused *Change
}

// changes compares the revision of f with the file.
func (r *reader) changes(opts ChangeOptions, f *SignatureField) ([]Change, *Change, error) {
	signed, err := r.revision(f.RevisionEnd)
	if err != nil {
		if r.err != nil {
			return nil, nil, r.err
		}
		return nil, nil, fromPDF(err)
	}
	return analyse(r.budget, opts, r.file, signed, r.doc, signed.Form())
}

// settle fills in what was changed, once it is known which later signatures
// verify. It returns the first change the signature does not permit, and the
// first one that waits for the revocation status of a visible signature it
// adds.
func settle(found comparison, s *Signature, passed, unknown map[int]int) (refused, pending *Change) {
	refused = found.refused
	for _, c := range found.changes {
		if c.needs != 0 && c.Allowed && (c.field == 0 || passed[c.needs] != c.field) {
			c.Allowed = false
			if c.field != 0 && unknown[c.needs] == c.field {
				c.Description = "a visible signature whose revocation status is not known was added"
				if pending == nil {
					x := c
					pending = &x
				}
			} else {
				c.Description = "a visible signature that does not verify was added"
				if refused == nil {
					x := c
					refused = &x
				}
			}
		}
		s.Changes = append(s.Changes, c)
	}
	return refused, pending
}
