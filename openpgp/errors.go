package openpgp

import "recursiveai.org/go/onecrypto/internal/errs"

var (
	// ErrNoSignatures is returned when data that should be signed carries no
	// signature. It matches onecrypto.ErrFormat.
	ErrNoSignatures = errs.New(errs.ErrFormat, "openpgp: no signatures, nothing was verified")
)

var errNoSigningKey = errs.New(errs.ErrPolicy, "openpgp: no key of the certificate may sign")

func malformed(what string) error { return errs.New(errs.ErrFormat, "openpgp: malformed "+what) }

func unsupported(what string) error {
	return errs.New(errs.ErrUnsupported, "openpgp: "+what+" not supported")
}

func notImplemented(what string) error {
	return errs.New(errs.ErrUnsupported, "openpgp: "+what+" is not implemented yet")
}

func limited(what string) error { return errs.New(errs.ErrLimit, "openpgp: "+what+" limit exceeded") }
