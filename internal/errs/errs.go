// Package errs holds the module's error categories. The root package
// re-exports them; they live here so that every package can return them
// without importing the root.
package errs

import "errors"

// The categories every error of the module matches with errors.Is.
var (
	ErrFormat      = errors.New("onecrypto: malformed data")
	ErrWrongKey    = errors.New("onecrypto: wrong or missing key")
	ErrPassphrase  = errors.New("onecrypto: wrong or missing passphrase")
	ErrTampered    = errors.New("onecrypto: integrity or signature check failed")
	ErrUnsupported = errors.New("onecrypto: unsupported algorithm or feature")
	ErrLimit       = errors.New("onecrypto: resource limit exceeded")
	ErrPolicy      = errors.New("onecrypto: refused by policy")
)

type combined struct{}

func (combined) Error() string { return "onecrypto: decryption failed: wrong key or altered data" }

func (combined) Is(target error) bool { return target == ErrWrongKey || target == ErrTampered }

// ErrDecryption matches both ErrWrongKey and ErrTampered. It is returned wherever
// telling the two apart would hand an attacker a decryption oracle.
var ErrDecryption error = combined{}

type categorized struct {
	category error
	msg      string
	cause    error
}

func (e *categorized) Error() string {
	if e.cause != nil {
		return e.msg + ": " + e.cause.Error()
	}
	return e.msg
}

func (e *categorized) Unwrap() []error {
	if e.cause != nil {
		return []error{e.category, e.cause}
	}
	return []error{e.category}
}

// New returns an error with the message msg that matches category.
func New(category error, msg string) error {
	return &categorized{category: category, msg: msg}
}

// Wrap returns an error that matches both category and cause.
func Wrap(category error, msg string, cause error) error {
	return &categorized{category: category, msg: msg, cause: cause}
}
