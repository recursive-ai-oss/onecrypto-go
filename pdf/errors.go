package pdf

import (
	"errors"
	"fmt"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onepdf"
	"recursiveai.org/go/onepdf/sign"
)

type pdfError struct {
	msg      string
	category error
}

func (e *pdfError) Error() string { return "pdf: " + e.msg }
func (e *pdfError) Unwrap() error { return e.category }

var (
	// ErrArgument is returned for options that cannot be used. It matches
	// onecrypto.ErrUnsupported.
	ErrArgument error = &pdfError{"invalid argument", onecrypto.ErrUnsupported}
	// ErrNoSignatures is returned for a file without a signature. Nothing was
	// verified. It matches onecrypto.ErrFormat.
	ErrNoSignatures = ades.ErrNoSignatures
	// ErrValidationData is returned when a level cannot be reached because a
	// certificate, a trust anchor or revocation data is missing, or because a
	// signature already in the file does not verify.
	ErrValidationData = ades.ErrValidationData
	// ErrNoTimestamper is returned when a level needs a time-stamp and none can
	// be asked for. It matches onecrypto.ErrUnsupported.
	ErrNoTimestamper error = &pdfError{"this level needs a Timestamper", onecrypto.ErrUnsupported}
	// ErrTimestamp is returned when a time-stamp could not be obtained or
	// cannot be used. It has no category of its own: the error it wraps keeps
	// its own, so that an authority that cannot be reached is not taken for
	// tampering. A token that is not one DER value also matches
	// onecrypto.ErrFormat.
	ErrTimestamp error = &pdfError{"no usable time-stamp", nil}
	// ErrNoRoom is returned when a signature does not fit the space reserved
	// for it in the file. It matches onecrypto.ErrLimit.
	ErrNoRoom error = &pdfError{"the signature does not fit the space reserved for it", onecrypto.ErrLimit}
	// ErrUnsupportedFile is returned for a file that the operation cannot be
	// applied to. It matches onecrypto.ErrUnsupported.
	ErrUnsupportedFile error = &pdfError{"the file does not allow this", onecrypto.ErrUnsupported}
	// ErrCertification is returned when the document's certification forbids
	// the signature. It matches onecrypto.ErrPolicy.
	ErrCertification error = &pdfError{"the certification of the document forbids this", onecrypto.ErrPolicy}
	// ErrSourceChanged is returned when the file given to complete a signature
	// is not the one that was prepared. It matches onecrypto.ErrTampered.
	ErrSourceChanged error = &pdfError{"the file is not the one that was prepared", onecrypto.ErrTampered}
	// ErrByteRange is the reason of a signature whose ByteRange or Contents
	// cannot be relied on. It matches onecrypto.ErrFormat.
	ErrByteRange error = &pdfError{"the signature's ByteRange or Contents cannot be relied on", onecrypto.ErrFormat}
	// ErrModified is the reason of a signature after which the file was changed
	// in a way it does not permit. It matches onecrypto.ErrTampered.
	ErrModified error = &pdfError{"the file was changed after signing", onecrypto.ErrTampered}
)

// fromPDF puts an error of the PDF library in the categories of package
// onecrypto, keeping the original in the chain.
func fromPDF(err error) error {
	var se *sign.SigningError
	var category error
	switch {
	case err == nil:
		return nil
	case errors.As(err, &se):
		switch se.Reason {
		case sign.ReasonContentsTooSmall:
			category = ErrNoRoom
		case sign.ReasonCertificationForbidsChanges, sign.ReasonCertificationNotFirst:
			category = ErrCertification
		default:
			category = ErrArgument
		}
	case errors.Is(err, onepdf.ErrPassword):
		category = onecrypto.ErrPassphrase
	case errors.Is(err, onepdf.ErrEncryption):
		category = onecrypto.ErrUnsupported
	case errors.Is(err, onepdf.ErrLimit):
		category = onecrypto.ErrLimit
	case errors.Is(err, onepdf.ErrFormat):
		category = onecrypto.ErrFormat
	default:
		return err
	}
	return fmt.Errorf("%w: %w", category, err)
}

// guard turns a panic on a hostile file into an error, so that none leaves the
// package.
func guard(err *error) {
	if p := recover(); p != nil {
		*err = fmt.Errorf("pdf: internal error reading the file: %w", onecrypto.ErrFormat)
	}
}
