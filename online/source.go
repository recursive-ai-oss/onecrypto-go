package online

import (
	"context"
	"net/http"
	"slices"
	"sync"
	"time"

	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
)

// TSA sends requests to a time-stamping authority over HTTP (RFC 3161 3.4).
// Package tsp makes the requests and verifies the answers:
//
//	client := &tsp.Client{Send: (&online.TSA{URL: url}).Send, Verify: verify}
type TSA struct {
	Fetcher *Fetcher
	// URL is the authority. It is the program's configuration, so the guard
	// does not apply to it.
	URL string
	// Header holds further request headers, such as credentials.
	Header http.Header `json:"-"`
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (TSA) String() string { return "online.TSA" }

// GoString does the same for %#v.
func (v TSA) GoString() string { return v.String() }

// Exchange posts a DER TimeStampReq and returns the answer, unverified. A
// conforming authority labels it application/timestamp-reply.
func (t *TSA) Exchange(ctx context.Context, request []byte) (*Response, error) {
	h := t.Header.Clone()
	if h == nil {
		h = http.Header{}
	}
	h.Set("Content-Type", "application/timestamp-query")
	return t.Fetcher.Do(ctx, &Request{Method: http.MethodPost, URL: t.URL, Trusted: true, Header: h, Body: request,
		MaxResponseBytes: maxProtocolBody})
}

// Send is Exchange returning the body alone, as tsp.Client asks.
func (t *TSA) Send(ctx context.Context, request []byte) ([]byte, error) {
	res, err := t.Exchange(ctx, request)
	if err != nil {
		return nil, err
	}
	return res.Body, nil
}

// Preference orders the sources of revocation data.
type Preference int

// The preferences.
const (
	// OCSPThenCRL asks the OCSP responder and turns to the lists when it gave
	// no verified answer.
	OCSPThenCRL Preference = iota
	// CRLThenOCSP asks the responder only when no current list was fetched.
	CRLThenOCSP
	// Both asks both.
	Both
)

// Attempt is one fetch of a [Source].
type Attempt struct {
	URL string
	// Err is nil when data was obtained.
	Err error
}

// Source fetches the issuer certificates and revocation data a validation is
// missing. It implements validate.Source; pass it to validate.ValidateContext:
//
//	report, err := validate.ValidateContext(ctx, cert, options, &online.Source{})
//
// All its URLs come from certificates and are untrusted. A fetch that fails is
// not an error of the validation: the data stays missing, and revocation is
// then unknown, never good. A Source may be used by several goroutines.
type Source struct {
	Fetcher    *Fetcher
	Preference Preference
	// Nonce asks OCSP responders to echo a nonce.
	Nonce bool
	// NoDeltas leaves delta lists alone.
	NoDeltas bool
	// UseCache reuses revocation data that is still current.
	UseCache bool
	// MaxFetches stops the source after this many fetches, so that a pile of
	// certificates cannot make it call without end. Default 64. A Source is
	// meant for one validation.
	MaxFetches int
	// Time is the reference time of the validation. Zero means now.
	Time time.Time

	mu       sync.Mutex
	attempts []Attempt
}

var _ validate.Source = (*Source)(nil)

const maxAttempts = 4096

func (s *Source) record(url string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.attempts) < maxAttempts {
		s.attempts = append(s.attempts, Attempt{url, err})
	}
}

func (s *Source) spent() bool {
	n := s.MaxFetches
	if n <= 0 {
		n = 64
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.attempts) >= n
}

// Attempts lists what has been tried so far.
func (s *Source) Attempts() []Attempt {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.attempts)
}

// Issuers returns the certificates at the caIssuers addresses of subject.
func (s *Source) Issuers(ctx context.Context, subject *pkix.Certificate) ([]*pkix.Certificate, error) {
	if subject == nil || s.spent() {
		return nil, nil
	}
	got, err := (&AIA{Fetcher: s.Fetcher}).FetchIssuers(ctx, subject)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		// An unreadable extension names no address; the validator judges it.
		return nil, nil
	}
	var out []*pkix.Certificate
	for _, g := range got {
		s.record(g.URL, g.Err)
		out = append(out, g.Certificates...)
	}
	return out, nil
}

// Revocation returns the OCSP responses and revocation lists for subject.
func (s *Source) Revocation(ctx context.Context, subject, issuer *pkix.Certificate) ([]*pkix.CRL, []*pkix.OCSPBasicResponse, error) {
	if subject == nil || s.spent() {
		return nil, nil, nil
	}
	var crls []*pkix.CRL
	var responses []*pkix.OCSPBasicResponse
	askOCSP := func() (usable bool) {
		if issuer == nil {
			return false
		}
		client := &OCSP{Fetcher: s.Fetcher, Nonce: s.Nonce, UseCache: s.UseCache, Time: s.Time}
		u, _, err := client.responder(subject)
		if err != nil {
			return false
		}
		answer, err := client.Query(ctx, subject, issuer)
		s.record(u, err)
		if err != nil {
			return false
		}
		responses = append(responses, answer.Response.Basic)
		// Whether to look further depends on a verified answer, so that a
		// forged one does not keep the lists from being asked.
		r, err := validate.CheckOCSP(answer.Response.Basic, subject, issuer, &validate.Options{Time: s.Time, Revocation: validate.RequireNone})
		return err == nil && r.Status != validate.RevocationUnknown
	}
	askCRL := func() (usable bool) {
		client := &CRL{Fetcher: s.Fetcher, NoDeltas: s.NoDeltas, UseCache: s.UseCache, Time: s.Time}
		got, err := client.FetchFor(ctx, subject)
		if err != nil {
			return false
		}
		for _, g := range got {
			s.record(g.URL, g.Err)
			if g.CRL != nil {
				crls = append(crls, g.CRL)
				usable = usable || g.Currency == Current
			}
		}
		return usable
	}
	switch s.Preference {
	case CRLThenOCSP:
		if !askCRL() {
			askOCSP()
		}
	case Both:
		askOCSP()
		askCRL()
	default:
		if !askOCSP() {
			askCRL()
		}
	}
	return crls, responses, ctx.Err()
}
