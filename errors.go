package onecrypto

import "recursiveai.org/go/onecrypto/internal/errs"

// The error categories.
var (
	// ErrFormat means the data is malformed.
	ErrFormat = errs.ErrFormat
	// ErrWrongKey means a needed key or certificate is missing or does not
	// fit.
	ErrWrongKey = errs.ErrWrongKey
	// ErrPassphrase means a passphrase is missing or wrong.
	ErrPassphrase = errs.ErrPassphrase
	// ErrTampered means an integrity or signature check failed.
	ErrTampered = errs.ErrTampered
	// ErrUnsupported means an algorithm or feature is not supported.
	ErrUnsupported = errs.ErrUnsupported
	// ErrLimit means a resource limit was exceeded.
	ErrLimit = errs.ErrLimit
	// ErrPolicy means the policy, or the trust the caller asked for, refused
	// the data.
	ErrPolicy = errs.ErrPolicy
	// ErrDecryption is returned by decryption where telling a wrong key from
	// altered data would help an attacker. It matches both ErrWrongKey and
	// ErrTampered.
	ErrDecryption = errs.ErrDecryption
)
