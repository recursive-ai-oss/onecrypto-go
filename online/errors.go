package online

import (
	"errors"
	"net/url"
	"strconv"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
)

// Reason says why a fetch failed.
type Reason int

// The reasons.
const (
	// InvalidURL means the URL does not parse.
	InvalidURL Reason = iota + 1
	// SchemeNotAllowed means a scheme other than http and https, or a method
	// other than GET, POST and HEAD.
	SchemeNotAllowed
	// UserInfoNotAllowed means the URL carries a user name or password.
	UserInfoNotAllowed
	// AddressBlocked means the guard refused the address.
	AddressBlocked
	// TooManyRedirects means the redirect limit was reached.
	TooManyRedirects
	// RedirectRejected means a redirect without a usable location, a loop, a
	// change from https to http, a location the guard refuses by its form, or
	// one that would send the request body to another origin.
	RedirectRejected
	// ResponseTooLarge means the body exceeds the size limit.
	ResponseTooLarge
	// Timeout means the time limit of the fetch ran out.
	Timeout
	// NetworkError means name resolution, connecting, TLS or HTTP failed.
	NetworkError
	// TruncatedBody means the body ended before its announced end.
	TruncatedBody
	// HTTPStatus means the server answered with a status that is not success.
	HTTPStatus
)

var reasonNames = [...]string{"", "invalid-url", "scheme-not-allowed", "user-info-not-allowed", "address-blocked",
	"too-many-redirects", "redirect-rejected", "response-too-large", "timeout", "network-error",
	"truncated-body", "http-status"}

// String returns the reason as a hyphenated word such as "address-blocked".
func (r Reason) String() string {
	if r > 0 && int(r) < len(reasonNames) {
		return reasonNames[r]
	}
	return "reason " + strconv.Itoa(int(r))
}

var (
	// ErrFetch matches every failure to fetch.
	ErrFetch = errors.New("online: fetch failed")
	// ErrNotFound matches a fetch or key lookup the server answered with
	// status 404 or 410.
	ErrNotFound = errors.New("online: not found")
	// ErrRateLimited matches a fetch the server refused with status 429.
	ErrRateLimited = errors.New("online: rate limited")
	// ErrRejected matches a request a server refused: a status that is not
	// success, or a refusal in the answer of one of the enrollment protocols.
	ErrRejected = errors.New("online: the server refused the request")
)

// Error is a failed fetch. It matches [ErrFetch], and also the module's policy
// category when the guard or a rule refused the request, its limit category
// for a size or redirect limit and its format category for a URL that does not
// parse.
type Error struct {
	Reason Reason
	// URL is the address that failed, without its query.
	URL string
	// Status and RetryAfter are set for HTTPStatus: the status code, and the
	// wait the server asked for, at most 24 hours.
	Status     int
	RetryAfter time.Duration
	// Err is the underlying error, which may be nil.
	Err error
}

// Error returns a description of the failure.
func (e *Error) Error() string {
	s := "online: " + e.Reason.String()
	if e.Status != 0 {
		s += " " + strconv.Itoa(e.Status)
	}
	if e.URL != "" {
		s += " (" + e.URL + ")"
	}
	if e.Err != nil {
		s += ": " + e.Err.Error()
	}
	return s
}

// Unwrap returns the underlying error.
func (e *Error) Unwrap() error { return e.Err }

// Is reports whether target is a category of the failure.
func (e *Error) Is(target error) bool {
	switch target {
	case ErrFetch:
		return true
	case ErrRejected:
		return e.Reason == HTTPStatus
	case ErrNotFound:
		return e.Status == 404 || e.Status == 410
	case ErrRateLimited:
		return e.Status == 429
	case errs.ErrPolicy:
		switch e.Reason {
		case SchemeNotAllowed, UserInfoNotAllowed, AddressBlocked, RedirectRejected:
			return true
		}
	case errs.ErrLimit:
		return e.Reason == ResponseTooLarge || e.Reason == TooManyRedirects
	case errs.ErrFormat:
		return e.Reason == InvalidURL
	}
	return false
}

func failure(r Reason, u *url.URL, err error) *Error {
	e := &Error{Reason: r, Err: err}
	if u != nil {
		c := *u
		c.User, c.RawQuery, c.ForceQuery, c.Fragment, c.RawFragment = nil, "", false, "", ""
		e.URL = c.String()
	}
	return e
}
