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
// caller who reads only the error is protected, with two exceptions: a later
// signature of a signer the caller trusts, and filling in a form where the
// caller asks for it. Accepted are:
//
//   - a document security store, document metadata, information and
//     extensions;
//   - invisible document time-stamps;
//   - unless the document is certified with level 1: invisible signature
//     fields and signatures, and signatures that show something, anywhere on
//     a page, if they verify and their signer is trusted.
//
// [ChangeOptions.AllowFormFilling] adds values for form fields that were empty,
// and [ChangeOptions.AllowAnnotations] annotations that show nothing on a
// document certified with level 3. The security store, metadata, information
// and field appearances may change only in objects that nothing else in the
// file refers to.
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
