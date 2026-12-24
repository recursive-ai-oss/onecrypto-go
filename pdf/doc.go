// Package pdf signs, augments and verifies PAdES signatures in PDF files (ETSI
// EN 319 142-1, ISO 32000-2 section 12.8). It reads and writes the files with
// onepdf and judges the signatures with package ades: this package finds the
// signatures, the byte ranges they cover, the document security store and what
// was changed in the file after each signature.
//
// It is a module of its own, so that the main module does not depend on a PDF
// library.
//
// # What a valid signature means
//
// A [Signature] is valid when it verifies over the bytes its ByteRange selects
// and everything added to the file after that revision is something the
// signature permits. The ByteRange must start at the beginning of the file, end
// at the end of a revision and leave out the signature's own Contents string
// and nothing else.
//
// Later changes are judged strictly, twice: by this package and by onepdf
// (package sign). A change is accepted only when both accept it. Anything that
// can alter what a page shows makes the earlier signature not valid, so that a
// caller who reads only the error is protected, with these exceptions: a later
// signature of a signer the caller trusts, filling in a form where the caller
// asks for it, and what the caller accepts unchecked. Accepted are:
//
//   - a document security store, document metadata, information and
//     extensions;
//   - invisible document time-stamps;
//   - unless the document is certified with level 1: invisible signature
//     fields and signatures, signatures that show something, anywhere on a
//     page, if they verify and their signer is trusted, and new default
//     resources of the form.
//
// Whoever the caller trusts can therefore cover a page with a later signature,
// and the earlier ones stay valid; [Signature.Changes] lists it.
//
// The form's default resources (/DR) are what a viewer draws with where a
// field or appearance does not say. Every entry the signed revision has must
// stay as it was, through references too, and a reference in place of a direct
// value, or the reverse, is a change. New ones are refused under a name
// that a signed default appearance or appearance stream uses without defining
// it; the one exception is a name that only default appearances use in a
// document with no fields but signature fields. Nothing may be added, not a
// category and not the entry itself, where a viewer may draw a signed field
// itself: a field other than a signature field has a widget with a box, and
// either no appearance for what it shows or a form with NeedAppearances.
//
// A field whose /Parent is not the field it is listed under is not filled in.
// Fields of one full name count as one: if one may not be filled in, none is,
// and no field is where the form holds a name that is not a string of plain
// text, or one too long to compare.
//
// [ChangeOptions.AllowFormFilling] adds values for form fields that were empty,
// and [ChangeOptions.AllowAnnotations] links that show nothing on a document
// certified with level 3; such a link may lead to any web or mail address and
// is listed as added. In the file as it ends up, an annotation that was there
// may differ only in its dates and name, and may not be deleted; a change that
// a later revision undoes is accepted. The security store, metadata, information and field
// appearances may change only in objects that nothing else in the file refers
// to.
//
// Some changes the document permits are refused because what they show couldn't
// be checked: a ticked box or chosen radio button, a new value for a field that
// already had one, an added note or highlight. They are listed with
// [Change.Unchecked] set. [ChangeOptions.AllowUncheckedVisibleContent] accepts
// them, together with the option for their kind; use it only when a person is
// shown the list of changes.
//
// The work of one call is bounded ([ChangeOptions.MaxSteps]) and stops with
// the context.
//
// Verification cannot say what a signed page looks like: content that a signer
// was shown differently (optional content, fonts left out of the file, scripts)
// is signed along with everything else.
//
// Nothing here opens a connection. Time-stamps and revocation data come from
// what the caller passes in.
package pdf
