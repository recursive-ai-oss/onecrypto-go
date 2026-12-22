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
// Later changes are judged strictly, and anything not listed here makes the
// earlier signature not valid:
//
//   - a document security store, document metadata and extensions;
//   - document time-stamps;
//   - unless the document is certified with level 1: new signature fields and
//     signatures, and the filling in of form fields that no signature has
//     locked;
//   - with certification level 3 only: annotations.
//
// A new signature field that shows something on a page is accepted only when
// its own signature verifies, because what it shows may hide signed content.
//
// Verification cannot say what a signed page looks like: content that a signer
// was shown differently (optional content, fonts left out of the file, scripts)
// is signed along with everything else.
//
// Nothing here opens a connection. Time-stamps and revocation data come from
// what the caller passes in.
package pdf
