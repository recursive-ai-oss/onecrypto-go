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
	// ErrKeyUnavailable means a private key held elsewhere was never asked to
	// work: no token for its service, its agent not reached, the context ended
	// first. Decryption passes on an error that matches it, and reports every
	// other failure of such a key as ErrDecryption.
	//
	// A crypto.Decrypter or KeyAgreer of your own wraps it only when the
	// failure happened before the ciphertext was sent anywhere and cannot
	// depend on it. Wrapping it for a refusal of the ciphertext tells whoever
	// sends messages whether their padding was right. When in doubt, leave it
	// out.
	ErrKeyUnavailable = errs.ErrKeyUnavailable
	// ErrDecryption is returned by decryption where telling a wrong key from
	// altered data would help an attacker. It matches both ErrWrongKey and
	// ErrTampered.
	ErrDecryption = errs.ErrDecryption
)
