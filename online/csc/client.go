// Package csc signs with keys held by a remote signing service that speaks the
// Cloud Signature Consortium API, version 2.
//
// A [Key] is a crypto.Signer, so it works wherever a key in memory does. The
// service is not trusted: replies are bounded in size and time, redirects are
// not followed, and every signature is verified against the certificate's
// public key before it is returned. Nothing is sent until a call asks for it.
//
// Access tokens come from a [TokenSource] of the caller's; PINs and one-time
// passwords from a function of the caller's. Neither appears in an error, nor
// does any text the service sent.
package csc

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/online"
)

const (
	defaultMaxResponse = 1 << 20
	defaultTimeout     = 30 * time.Second
	maxPages           = 64
	maxCredentials     = 10000
	maxCertificates    = 16
	maxSignatures      = 1000
)

// Reason is the kind of a failure.
type Reason int

// The reasons.
const (
	// Unauthorized means there is no access token, or the service refuses it.
	Unauthorized Reason = iota + 1
	// ServiceError means the service refused the request.
	ServiceError
	// Throttled means the service asks to be called less often.
	Throttled
	// Transport means the exchange with the service failed.
	Transport
	// Malformed means the service's answer cannot be read.
	Malformed
	// Limit means a size limit was exceeded.
	Limit
	// Unusable means the credential cannot be used to sign.
	Unusable
	// Pending means the authorisation waits for something outside this call.
	Pending
	// BadSignature means what the service returned does not verify.
	BadSignature
	// Algorithm means the credential does not sign that way.
	Algorithm
	// Argument means the call was wrong; nothing was sent.
	Argument
)

var reasonNames = [...]string{"", "not authorised", "the service refused", "throttled", "transport failed",
	"malformed answer", "limit exceeded", "credential unusable", "authorisation pending", "signature does not verify",
	"algorithm not supported", "invalid argument"}

// String describes the reason.
func (r Reason) String() string {
	if r > 0 && int(r) < len(reasonNames) {
		return reasonNames[r]
	}
	return "reason " + strconv.Itoa(int(r))
}

// Error is a failed use of a signing service.
type Error struct {
	Reason Reason
	// Status is the HTTP status of a refusal, or 0, and RetryAfter what the
	// service asked to be waited.
	Status     int
	RetryAfter time.Duration
	// Code is the service's error code, such as "invalid_request", if it is one
	// that cannot carry a secret.
	Code string
	// Err is the underlying error, which may be nil.
	Err error
}

// Error describes the failure.
func (e *Error) Error() string {
	s := "csc: " + e.Reason.String()
	if e.Status != 0 {
		s += " (HTTP " + strconv.Itoa(e.Status) + ")"
	}
	if e.Code != "" {
		s += " " + e.Code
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
	case errs.ErrPassphrase:
		return e.Reason == Unauthorized
	case errs.ErrFormat:
		return e.Reason == Malformed || e.Reason == Argument
	case errs.ErrLimit:
		return e.Reason == Limit || e.Reason == Throttled
	case errs.ErrTampered:
		return e.Reason == BadSignature
	case errs.ErrUnsupported:
		return e.Reason == Algorithm || e.Reason == Unusable
	}
	return false
}

func fail(r Reason) *Error { return &Error{Reason: r} }

// TokenSource returns the access token of the service. refresh says that the
// service refused the last one.
type TokenSource func(ctx context.Context, refresh bool) (string, error)

// Token returns a source of one fixed token.
func Token(token string) TokenSource {
	return func(context.Context, bool) (string, error) { return token, nil }
}

// TokenOption changes how [ClientCredentials] reaches the token endpoint.
type TokenOption func(*tokenConfig)

type tokenConfig struct{ http bool }

// TokenOverHTTP permits an http token URL, which shows the client secret and
// the token to the network. For an endpoint on the same host.
func TokenOverHTTP() TokenOption { return func(c *tokenConfig) { c.http = true } }

// ClientCredentials returns a source that gets tokens from an OAuth 2.0 token
// endpoint with the client credentials grant (RFC 6749 4.4), and keeps each
// until it expires or is refused. A nil f is the default fetcher. tokenURL is
// the program's own configuration. It must be an https URL, since the request
// carries the client secret, unless [TokenOverHTTP] is given.
func ClientCredentials(f *online.Fetcher, tokenURL, id, secret string, options ...TokenOption) TokenSource {
	var cfg tokenConfig
	for _, o := range options {
		o(&cfg)
	}
	var mu sync.Mutex
	var token string
	var until time.Time
	return func(ctx context.Context, refresh bool) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if !refresh && token != "" && (until.IsZero() || time.Now().Before(until)) {
			return token, nil
		}
		form := url.Values{"grant_type": {"client_credentials"}, "client_id": {id}, "client_secret": {secret}}
		res, err := f.Do(ctx, &online.Request{Method: http.MethodPost, URL: tokenURL, Body: []byte(form.Encode()),
			Header:  http.Header{"Content-Type": {"application/x-www-form-urlencoded"}},
			Trusted: true, RequireHTTPS: !cfg.http, MaxRedirects: -1, MaxResponseBytes: 64 << 10, Timeout: defaultTimeout})
		if err != nil {
			return "", failure(ctx, res, err)
		}
		var out struct {
			AccessToken string `json:"access_token"`
			ExpiresIn   int64  `json:"expires_in"`
		}
		if json.Unmarshal(res.Body, &out) != nil || out.AccessToken == "" {
			return "", fail(Malformed)
		}
		token, until = out.AccessToken, time.Time{}
		if out.ExpiresIn > 0 && out.ExpiresIn < 1<<31 {
			until = time.Now().Add(time.Duration(max(out.ExpiresIn-30, 0)) * time.Second)
		}
		return token, nil
	}
}

// Options says where the service is.
type Options struct {
	// BaseURL is the service's base address, which ends in "csc/v2".
	BaseURL string
	// Token gives the access token.
	Token TokenSource
	// Fetcher makes the requests. Nil means the default one.
	Fetcher *online.Fetcher
	// UntrustedURL says that BaseURL came from outside the program, from a
	// document or a user of a service: the network guard of package online then
	// applies to it.
	UntrustedURL bool
	// AllowHTTP permits an http address, which shows tokens, PINs and
	// authorisations to the network. For a service on the same host.
	AllowHTTP bool
	// MaxResponseBytes bounds each answer. Zero means 1 MiB.
	MaxResponseBytes int64
	// Timeout bounds each request. Zero means 30 seconds.
	Timeout time.Duration
}

// Client calls a signing service. It is safe for use by several goroutines.
type Client struct{ opts Options }

// NewClient returns a client. It does no I/O.
func NewClient(o Options) *Client {
	if o.MaxResponseBytes <= 0 {
		o.MaxResponseBytes = defaultMaxResponse
	}
	if o.Timeout <= 0 {
		o.Timeout = defaultTimeout
	}
	if o.BaseURL != "" && !strings.HasSuffix(o.BaseURL, "/") {
		o.BaseURL += "/"
	}
	return &Client{o}
}

// safeCode returns a service's error code if it has the form of one, which no
// token, PIN or activation data echoed back has.
func safeCode(s string) string {
	if len(s) > 40 || strings.Trim(s, "abcdefghijklmnopqrstuvwxyz_") != "" {
		return ""
	}
	return s
}

// failure reads an error of a fetch.
func failure(ctx context.Context, res *online.Response, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var fe *online.Error
	if !errors.As(err, &fe) {
		return &Error{Reason: Transport, Err: err}
	}
	switch fe.Reason {
	case online.ResponseTooLarge:
		return &Error{Reason: Limit, Err: fe}
	case online.HTTPStatus:
		e := &Error{Reason: ServiceError, Status: fe.Status, RetryAfter: fe.RetryAfter}
		switch fe.Status {
		case http.StatusUnauthorized:
			e.Reason = Unauthorized
		case http.StatusTooManyRequests:
			e.Reason = Throttled
		}
		var body struct {
			Error string `json:"error"`
		}
		if res != nil && json.Unmarshal(res.Body, &body) == nil {
			e.Code = safeCode(body.Error)
		}
		return e
	}
	return &Error{Reason: Transport, Err: fe}
}

// call posts in to an endpoint and reads the answer into out. It returns the
// HTTP status.
func (c *Client) call(ctx context.Context, endpoint string, authorize bool, in, out any) (int, error) {
	body, err := json.Marshal(in)
	if err != nil {
		return 0, &Error{Reason: Argument, Err: err}
	}
	for attempt := 0; ; attempt++ {
		header := http.Header{"Content-Type": {"application/json"}, "Accept": {"application/json"}}
		if authorize {
			if c.opts.Token == nil {
				return 0, fail(Unauthorized)
			}
			token, err := c.opts.Token(ctx, attempt > 0)
			if err != nil {
				return 0, &Error{Reason: Unauthorized, Err: err}
			}
			if token == "" || strings.ContainsFunc(token, func(r rune) bool { return r <= ' ' || r >= 0x7f }) {
				return 0, fail(Unauthorized)
			}
			header.Set("Authorization", "Bearer "+token)
		}
		res, err := c.opts.Fetcher.Do(ctx, &online.Request{Method: http.MethodPost, URL: c.opts.BaseURL + endpoint,
			Header: header, Body: body, Trusted: !c.opts.UntrustedURL, RequireHTTPS: !c.opts.AllowHTTP,
			MaxRedirects: -1, MaxResponseBytes: c.opts.MaxResponseBytes, Timeout: c.opts.Timeout})
		if err != nil {
			e := failure(ctx, res, err)
			var ce *Error
			// A token that ran out is asked for again, once.
			if authorize && attempt == 0 && errors.As(e, &ce) && ce.Reason == Unauthorized {
				continue
			}
			return 0, e
		}
		answer := bytes.TrimSpace(res.Body)
		if len(answer) == 0 || answer[0] != '{' || json.Unmarshal(answer, out) != nil {
			return res.Status, fail(Malformed)
		}
		return res.Status, nil
	}
}

// Info is what a service says of itself.
type Info struct {
	Specs    string   `json:"specs"`
	Name     string   `json:"name"`
	Logo     string   `json:"logo"`
	Region   string   `json:"region"`
	AuthType []string `json:"authType"`
	OAuth2   string   `json:"oauth2"`
	Methods  []string `json:"methods"`
}

// Info asks the service about itself. No token is sent.
func (c *Client) Info(ctx context.Context) (*Info, error) {
	var out Info
	if _, err := c.call(ctx, "info", false, struct{}{}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Credentials lists the identifiers of the credentials the token gives access
// to.
func (c *Client) Credentials(ctx context.Context) ([]string, error) {
	all := []string{}
	page := ""
	for range maxPages {
		in := map[string]any{}
		if page != "" {
			in["pageToken"] = page
		}
		var out struct {
			IDs  []string `json:"credentialIDs"`
			Next string   `json:"nextPageToken"`
		}
		if _, err := c.call(ctx, "credentials/list", true, in, &out); err != nil {
			return nil, err
		}
		if all = append(all, out.IDs...); len(all) > maxCredentials {
			return nil, fail(Limit)
		}
		if out.Next == "" {
			return all, nil
		}
		page = out.Next
	}
	return nil, fail(Limit)
}

// Credential describes a signing credential.
type Credential struct {
	ID string
	// Enabled says that the key may be used.
	Enabled bool
	// Algorithms are the object identifiers of the signature algorithms the key
	// offers.
	Algorithms []string
	KeyLength  int
	Curve      string
	// Certificates is the chain in DER, the key's own certificate first.
	Certificates [][]byte
	// SCAL is the sole control assurance level, 1 or 2.
	SCAL int
	// Multisign is how many signatures one authorisation may cover.
	Multisign int
	// AuthMode is "explicit" (the service takes a PIN or one-time password)
	// or "oauth2code" (an OAuth authorisation of the credential).
	AuthMode string
	// AuthObjects says what an explicit authorisation asks for.
	AuthObjects []AuthObject
}

// AuthObject is something an explicit authorisation asks for.
type AuthObject struct {
	Type        string `json:"type"`
	ID          string `json:"id"`
	Format      string `json:"format"`
	Label       string `json:"label"`
	Description string `json:"description"`
}

// Credential asks about one credential. An answer outside the specification,
// with another assurance level or no signature per authorisation, is refused.
func (c *Client) Credential(ctx context.Context, id string) (*Credential, error) {
	var out struct {
		Key struct {
			Status string   `json:"status"`
			Algo   []string `json:"algo"`
			Len    int      `json:"len"`
			Curve  string   `json:"curve"`
		} `json:"key"`
		Cert struct {
			Certificates []string `json:"certificates"`
		} `json:"cert"`
		Auth struct {
			Mode    string       `json:"mode"`
			Objects []AuthObject `json:"objects"`
		} `json:"auth"`
		SCAL      string `json:"SCAL"`
		Multisign int    `json:"multisign"`
	}
	in := map[string]any{"credentialID": id, "certificates": "chain", "certInfo": true, "authInfo": true}
	if _, err := c.call(ctx, "credentials/info", true, in, &out); err != nil {
		return nil, err
	}
	scal := map[string]int{"": 1, "1": 1, "2": 2}[out.SCAL]
	if scal == 0 || out.Multisign < 1 {
		return nil, fail(Malformed)
	}
	if len(out.Cert.Certificates) > maxCertificates {
		return nil, fail(Limit)
	}
	cred := &Credential{ID: id, Enabled: out.Key.Status == "enabled", Algorithms: out.Key.Algo, KeyLength: out.Key.Len,
		Curve: out.Key.Curve, SCAL: scal, Multisign: out.Multisign, AuthMode: out.Auth.Mode, AuthObjects: out.Auth.Objects}
	for _, s := range out.Cert.Certificates {
		der, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil, fail(Malformed)
		}
		cred.Certificates = append(cred.Certificates, der)
	}
	return cred, nil
}

// AuthValue is what answers an [AuthObject].
type AuthValue struct {
	ID    string `json:"id"`
	Value string `json:"value"`
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (AuthValue) String() string { return "csc.AuthValue" }

// GoString does the same for %#v.
func (v AuthValue) GoString() string { return v.String() }

func encodeAll(values [][]byte) []string {
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = base64.StdEncoding.EncodeToString(v)
	}
	return out
}

// Authorize asks for the activation data (SAD) that lets digests be signed with
// a credential whose authorisation is explicit. hashOID names the hash of the
// digests. An authorisation the service will only finish later gives an error
// with the reason [Pending].
func (c *Client) Authorize(ctx context.Context, id string, digests [][]byte, hashOID string, auth []AuthValue) (string, error) {
	if len(digests) == 0 || len(digests) > maxSignatures {
		return "", fail(Argument)
	}
	in := map[string]any{"credentialID": id, "numSignatures": len(digests), "hashes": encodeAll(digests),
		"hashAlgorithmOID": hashOID, "authData": auth}
	var out struct {
		SAD    string `json:"SAD"`
		Handle string `json:"handle"`
	}
	status, err := c.call(ctx, "credentials/authorize", true, in, &out)
	switch {
	case status == http.StatusAccepted || err == nil && out.SAD == "" && out.Handle != "":
		return "", fail(Pending)
	case err != nil:
		return "", err
	case out.SAD == "":
		return "", fail(Malformed)
	}
	return out.SAD, nil
}
