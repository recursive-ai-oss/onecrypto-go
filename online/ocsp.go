package online

import (
	"bytes"
	"context"
	"crypto"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/ocsp"
	"recursiveai.org/go/onecrypto/pkix"
)

const maxProtocolBody = 1 << 20

var (
	// ErrNoResponder means the certificate names no OCSP responder over HTTP
	// and none was given.
	ErrNoResponder = errs.New(errs.ErrUnsupported, "online: no OCSP responder")
	// ErrCertIDMismatch means the response answers about another certificate.
	ErrCertIDMismatch = errs.New(errs.ErrTampered, "online: the OCSP response is not about this certificate")
	// ErrNonceMismatch means the response echoes another nonce, or none where
	// one was required.
	ErrNonceMismatch = errs.New(errs.ErrTampered, "online: the OCSP nonce does not match")
)

// ResponderError is an OCSP responder's refusal to answer (RFC 6960 4.2.1). It
// is not signed, so it proves nothing about its sender.
type ResponderError struct{ Status pkix.OCSPResponseStatus }

// Error returns the status.
func (e *ResponderError) Error() string { return "online: OCSP responder: " + e.Status.String() }

// OCSP asks responders about certificates (RFC 6960 Appendix A, RFC 5019). It
// does not check who signed an answer: give [OCSPAnswer.Raw] to ocsp.Verify, or
// the response to the validator. The zero value is ready to use.
type OCSP struct {
	Fetcher *Fetcher
	// Responder is a URL to ask instead of the one the certificate names. It
	// is the program's configuration, so the guard does not apply to it.
	Responder string
	// Hash names the certificate in the request. Zero means SHA-1, which every
	// responder accepts.
	Hash crypto.Hash
	// Nonce sends a random nonce (RFC 9654) and refuses another in the answer;
	// RequireNonce also refuses an answer without one.
	Nonce, RequireNonce bool
	// Post always uses POST. Otherwise a short request without a nonce is sent
	// with GET first.
	Post bool
	// UseCache reuses an answer for as long as it is current at Time. A
	// request with a nonce is never cached. It is kept before its signature has
	// been checked, so a forged answer stays until its own dates run out.
	UseCache bool
	// Time is the instant a stored answer must be current at. Zero means now.
	Time time.Time
}

// OCSPAnswer is a response that answers the request.
type OCSPAnswer struct {
	URL string
	// Raw is the whole response and Response its parsed form.
	Raw      []byte
	Response *pkix.OCSPResponse
	// Claimed is what the response says about the certificate. Its signature
	// has not been checked: do not act on it alone.
	Claimed pkix.OCSPSingleResponse
	// NonceEchoed is true when the response repeats the request's nonce.
	NonceEchoed bool
	FromCache   bool
}

func single(r *pkix.OCSPResponse, cert, issuer *pkix.Certificate) (pkix.OCSPSingleResponse, bool) {
	if r.Basic != nil {
		for _, s := range r.Basic.Responses {
			if s.CertID.Matches(cert, issuer) {
				return s, true
			}
		}
	}
	return pkix.OCSPSingleResponse{}, false
}

func (c *OCSP) responder(cert *pkix.Certificate) (url string, trusted bool, err error) {
	if c.Responder != "" {
		return c.Responder, true, nil
	}
	list, err := accessLocations(cert, oidAccessOCSP)
	if err != nil {
		return "", false, err
	}
	for _, u := range list {
		if l := strings.ToLower(u); strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://") {
			return u, false, nil
		}
	}
	return "", false, ErrNoResponder
}

// Query asks about cert, issued by issuer. The errors are [ErrNoResponder], an
// *[Error] from the fetch, a *[ResponderError], [ErrCertIDMismatch],
// [ErrNonceMismatch], or a format or unsupported error for the response.
func (c *OCSP) Query(ctx context.Context, cert, issuer *pkix.Certificate) (*OCSPAnswer, error) {
	if cert == nil || issuer == nil {
		return nil, errs.New(errs.ErrFormat, "online: OCSP needs the certificate and its issuer")
	}
	responder, trusted, err := c.responder(cert)
	if err != nil {
		return nil, err
	}
	var nonce []byte
	if c.Nonce || c.RequireNonce {
		nonce = ocsp.NewNonce()
	}
	request, err := ocsp.CreateRequest(issuer, []*pkix.Certificate{cert}, &ocsp.RequestOptions{Hash: c.Hash, Nonce: nonce})
	if err != nil {
		return nil, err
	}

	at := c.Time
	if at.IsZero() {
		at = time.Now()
	}
	send := func(r *Request) (*Response, error) {
		r.Trusted, r.MaxResponseBytes = trusted, maxProtocolBody
		if c.UseCache && nonce == nil {
			r.Cache = ContentCache
			r.Reusable = func(body []byte) bool {
				res, err := pkix.ParseOCSPResponse(body, nil)
				if err != nil || res.Status != pkix.OCSPSuccessful {
					return false
				}
				s, ok := single(res, cert, issuer)
				next := s.NextUpdate
				if next.IsZero() {
					next = s.ThisUpdate.Add(7 * 24 * time.Hour)
				}
				return ok && currency(s.ThisUpdate, next, at) == Current
			}
		}
		return c.Fetcher.Do(ctx, r)
	}

	var res *Response
	get := !c.Post && nonce == nil && len(request) <= 255 && !strings.ContainsAny(responder, "?#")
	if get {
		// RFC 6960 A.1: the URL, a slash and the URL-encoded base64.
		res, err = send(&Request{URL: strings.TrimSuffix(responder, "/") + "/" +
			url.QueryEscape(base64.StdEncoding.EncodeToString(request))})
		var fe *Error
		get = err == nil || !errors.As(err, &fe) || fe.Reason != HTTPStatus
	}
	if !get {
		res, err = send(&Request{Method: http.MethodPost, URL: responder, Body: request, Idempotent: true,
			Header: http.Header{"Content-Type": {"application/ocsp-request"}}})
	}
	if err != nil {
		return nil, err
	}

	parsed, err := pkix.ParseOCSPResponse(res.Body, nil)
	if err != nil {
		return nil, err
	}
	if parsed.Status != pkix.OCSPSuccessful {
		return nil, &ResponderError{parsed.Status}
	}
	if parsed.Basic == nil {
		return nil, errs.New(errs.ErrUnsupported, "online: OCSP response of an unknown type")
	}
	out := &OCSPAnswer{URL: responder, Raw: res.Body, Response: parsed, FromCache: res.FromCache}
	var ok bool
	if out.Claimed, ok = single(parsed, cert, issuer); !ok {
		return nil, ErrCertIDMismatch
	}
	if nonce != nil {
		echoed, err := parsed.Basic.Extensions.Nonce()
		if err != nil {
			return nil, err
		}
		switch {
		case echoed == nil && c.RequireNonce, echoed != nil && !bytes.Equal(echoed, nonce):
			return nil, ErrNonceMismatch
		}
		out.NonceEchoed = echoed != nil
	}
	return out, nil
}
