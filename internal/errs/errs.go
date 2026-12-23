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

	ErrKeyUnavailable = errors.New("onecrypto: the key could not be used; nothing was asked of it")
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

type tagged struct{ err, tag error }

func (t tagged) Error() string        { return t.err.Error() }
func (t tagged) Unwrap() error        { return t.err }
func (t tagged) Is(target error) bool { return target == t.tag }

// Tag returns err, which also matches the sentinel tag itself, without
// matching the sentinel's category.
func Tag(err, tag error) error { return tagged{err, tag} }

type unattempted struct{ err error }

func (u unattempted) Error() string   { return u.err.Error() }
func (u unattempted) Unwrap() []error { return []error{u.err, ErrKeyUnavailable} }

// Unattempted marks err, which must not be nil, as matching ErrKeyUnavailable:
// see there for what a caller promises by it.
func Unattempted(err error) error { return unattempted{err} }

// Attempted returns err for a failure that follows an attempt, so that it no
// longer matches ErrKeyUnavailable, however deep the mark is: an error of a
// caller's hook may carry it too. It matches everything else err does.
func Attempted(err error) error {
	if u, ok := err.(unattempted); ok {
		err = u.err
	}
	if errors.Is(err, ErrKeyUnavailable) {
		return attempted{err}
	}
	return err
}

// attempted has no Unwrap method, which would show errors.Is the mark.
type attempted struct{ err error }

func (a attempted) Error() string { return a.err.Error() }

func (a attempted) Is(target error) bool {
	return target != ErrKeyUnavailable && errors.Is(a.err, target)
}

func (a attempted) As(target any) bool { return errors.As(a.err, target) }
