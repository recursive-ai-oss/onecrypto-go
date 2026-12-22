package online

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"maps"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// The defaults of a fetch.
const (
	defaultMaxResponse = 4 << 20
	defaultTimeout     = 20 * time.Second
	defaultRedirects   = 3
)

// Options configures a [Fetcher]. The zero value is the safe default.
type Options struct {
	// Guard says which addresses untrusted URLs may reach.
	Guard Guard
	// Resolver looks up host names. Nil means [net.DefaultResolver]. The guard
	// applies to what it returns.
	Resolver Resolver
	// DialContext opens connections, to an IP address already checked. Nil
	// means that of Transport, or a plain [net.Dialer].
	DialContext DialFunc
	// Transport carries the exchanges. Nil means a transport of the fetcher's
	// own. A *[http.Transport] is copied, and its copy for untrusted URLs uses
	// the guarded dialer, no proxy and no client certificate. Any other
	// RoundTripper resolves and connects by itself, so it is refused for
	// untrusted URLs unless TransportChecksAddresses is set.
	Transport http.RoundTripper
	// TransportChecksAddresses states that a Transport which is not a
	// *http.Transport enforces the address rules itself.
	TransportChecksAddresses bool
	// TLSConfig, if set, replaces the TLS configuration of the transport: extra
	// roots or a client certificate, which only trusted URLs are offered.
	TLSConfig *tls.Config
	// UserAgent is sent with every request. Empty means "onecrypto".
	UserAgent string
	// MaxResponseBytes bounds every response body. Zero means the limit of
	// each request, by default 4 MiB.
	MaxResponseBytes int64
	// Timeout bounds one fetch, redirects and body included. Default 20 s.
	Timeout time.Duration
	// MaxRedirects is the most redirects followed. Zero means 3, a negative
	// value none.
	MaxRedirects int
	// Cache stores responses for the requests that ask for caching. Nil means
	// a [MemoryCache] of the fetcher's own.
	Cache Cache
	// Now is the clock of the cache. Nil means [time.Now].
	Now func() time.Time
	// Record, if set, receives every exchange.
	Record *Recording
	// Replay, if set, answers every request from a recording. No connection is
	// opened and no name is looked up.
	Replay *Recording
}

// Fetcher performs HTTP requests under the guard and the limits. It is safe for
// use by several goroutines.
type Fetcher struct {
	opts             Options
	guard            Guard
	resolver         Resolver
	trusted, guarded http.RoundTripper
}

// New returns a fetcher. A nil o is the zero value. It does no I/O.
func New(o *Options) *Fetcher {
	f := &Fetcher{}
	if o != nil {
		f.opts = *o
	}
	f.guard = f.opts.Guard
	f.guard.Permit = append(f.guard.Permit[:0:0], f.guard.Permit...)
	f.resolver = f.opts.Resolver
	if f.resolver == nil {
		f.resolver = net.DefaultResolver
	}
	if f.opts.Cache == nil {
		f.opts.Cache = NewMemoryCache(0, 0)
	}
	f.trusted, f.guarded = f.transports(&f.opts)
	return f
}

var shared = New(nil)

func orShared(f *Fetcher) *Fetcher {
	if f == nil {
		return shared
	}
	return f
}

// CloseIdleConnections closes the connections kept for reuse.
func (f *Fetcher) CloseIdleConnections() {
	for _, t := range []http.RoundTripper{f.trusted, f.guarded} {
		if c, ok := t.(interface{ CloseIdleConnections() }); ok {
			c.CloseIdleConnections()
		}
	}
}

// Request is one fetch.
type Request struct {
	// Method is GET, the default, POST or HEAD.
	Method string
	URL    string
	// Header holds further request headers. They are not sent after a redirect
	// to another origin.
	Header http.Header `json:"-"`
	// Body is the body of a POST.
	Body []byte `json:"-"`
	// Trusted says that the URL is the program's own configuration and not
	// taken from a certificate, a message, an address or anything else from
	// outside: the guard then does not apply to it. It still applies to every
	// redirect.
	Trusted bool
	// RequireHTTPS refuses an http URL, as the first one or after a redirect.
	RequireHTTPS bool
	// Idempotent says that a POST may be sent again if a reused connection
	// turns out to have been closed.
	Idempotent bool
	// MaxResponseBytes bounds the body. Zero means 4 MiB. A lower limit of the
	// fetcher applies as well.
	MaxResponseBytes int64
	// Timeout bounds this fetch. Zero means that of the fetcher.
	Timeout time.Duration
	// MaxRedirects, if not zero, replaces that of the fetcher; negative means
	// none.
	MaxRedirects int
	// Cache says how the response is cached. Default NoCache.
	Cache CacheMode
	// Reusable judges a stored body under ContentCache.
	Reusable func(body []byte) bool
	// ServeStale lets HTTPCache answer with a stale response when the server
	// cannot be reached or fails, unless the response forbade it.
	ServeStale bool
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (Request) String() string { return "online.Request" }

// GoString does the same for %#v.
func (v Request) GoString() string { return v.String() }

// Response is the answer to a fetch.
type Response struct {
	Status int
	Header http.Header `json:"-"`
	Body   []byte      `json:"-"`
	// Redirects is the number of redirects followed.
	Redirects int
	// FromCache means the body was stored from an earlier fetch; Revalidated
	// that the server confirmed it is still current, and Stale that it is past
	// its freshness and the server could not be asked.
	FromCache, Revalidated, Stale bool
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (Response) String() string { return "online.Response" }

// GoString does the same for %#v.
func (v Response) GoString() string { return v.String() }

// Do performs the request. The error is nil only for a status of success
// (2xx); otherwise it is an *[Error], or the context's error when ctx ends. A
// response with an [HTTPStatus] error is returned with it.
func (f *Fetcher) Do(ctx context.Context, r *Request) (*Response, error) {
	f = orShared(f)
	if r == nil {
		return nil, failure(InvalidURL, nil, nil)
	}
	method := r.Method
	if method == "" {
		method = http.MethodGet
	}
	u, err := f.checkURL(r.URL, !r.Trusted, r.RequireHTTPS)
	if err != nil {
		return nil, err
	}
	if method != http.MethodGet && method != http.MethodPost && method != http.MethodHead {
		return nil, failure(SchemeNotAllowed, u, errors.New("method not allowed"))
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	timeout := r.Timeout
	if timeout <= 0 {
		timeout = f.opts.Timeout
	}
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	limit := r.MaxResponseBytes
	if m := f.opts.MaxResponseBytes; m > 0 && (limit <= 0 || m < limit) {
		limit = m
	}
	if limit <= 0 {
		limit = defaultMaxResponse
	}

	var key string
	var stored *CacheEntry
	header := r.Header
	caching := r.Cache == ContentCache || r.Cache == HTTPCache && method == http.MethodGet
	if caching {
		key = cacheKey(r, method, u)
		if e, ok := f.opts.Cache.Get(key); ok && int64(len(e.Body)) <= limit {
			switch {
			case r.Cache == ContentCache:
				if r.Reusable != nil && r.Reusable(bytes.Clone(e.Body)) {
					return e.response(), nil
				}
			case e.fresh(f.now()):
				return e.response(), nil
			default:
				stored = &e
				header = e.conditional(header)
			}
		}
	}

	bounded, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	sent := f.now()
	res, err := f.follow(bounded, r, method, u, header, limit)
	if err != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if stored != nil && res != nil && res.Status == http.StatusNotModified && res.Redirects == 0 {
		e := stored.revalidated(res.Header, sent, f.now())
		f.opts.Cache.Put(key, e)
		out := e.response()
		out.Revalidated = true
		return out, nil
	}
	if err != nil {
		var fe *Error
		if r.ServeStale && stored != nil && stored.mayServeStale() && errors.As(err, &fe) && fe.unreachable() {
			out := stored.response()
			out.Stale = true
			return out, nil
		}
		return res, err
	}
	// Only what the URL itself answered is kept under it.
	if caching && res.Status == http.StatusOK && res.Redirects == 0 && storable(res.Header) {
		f.opts.Cache.Put(key, CacheEntry{Status: res.Status, Header: res.Header.Clone(), Body: bytes.Clone(res.Body),
			Requested: sent, Received: f.now()})
	}
	return res, nil
}

func (e *Error) unreachable() bool {
	switch e.Reason {
	case NetworkError, Timeout, TruncatedBody:
		return true
	case HTTPStatus:
		return e.Status >= 500
	}
	return false
}

func (f *Fetcher) now() time.Time {
	if f.opts.Now != nil {
		return f.opts.Now()
	}
	return time.Now()
}

// checkURL parses raw and applies the rules that need no connection.
func (f *Fetcher) checkURL(raw string, guarded, httpsOnly bool) (*url.URL, error) {
	if len(raw) > 32<<10 {
		return nil, failure(InvalidURL, nil, errors.New("too long"))
	}
	u, err := url.Parse(raw)
	if err != nil {
		// The parse error would repeat the whole URL, password included.
		return nil, failure(InvalidURL, nil, nil)
	}
	return u, f.check(u, guarded, httpsOnly)
}

func (f *Fetcher) check(u *url.URL, guarded, httpsOnly bool) error {
	switch {
	case u.Scheme == "":
		return failure(InvalidURL, u, nil)
	case u.Scheme != "https" && (u.Scheme != "http" || httpsOnly):
		return failure(SchemeNotAllowed, u, nil)
	case u.User != nil:
		return failure(UserInfoNotAllowed, u, nil)
	}
	host := u.Hostname()
	if u.Opaque != "" || host == "" || strings.ContainsFunc(host, func(r rune) bool { return r <= ' ' || r >= 0x7f }) {
		return failure(InvalidURL, u, nil)
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return failure(InvalidURL, u, nil)
		}
	}
	address, isAddress := literal(strings.TrimSuffix(host, "."))
	// Some resolvers read "2130706433" or "127.1" as an address. No domain
	// ends in a number, so such a host is an address badly written.
	if !isAddress && endsInNumber(host) {
		return failure(InvalidURL, u, errors.New("not a host name or an address"))
	}
	if guarded && isAddress && f.guard.Blocked(address) {
		return failure(AddressBlocked, u, nil)
	}
	return nil
}

func endsInNumber(host string) bool {
	host = strings.TrimSuffix(host, ".")
	last := strings.ToLower(host[strings.LastIndexByte(host, '.')+1:])
	if hex, ok := strings.CutPrefix(last, "0x"); ok {
		return strings.Trim(hex, "0123456789abcdef") == ""
	}
	return last != "" && strings.Trim(last, "0123456789") == ""
}

func defaultPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

// sameOrigin reports whether headers and bodies meant for from may go to to:
// the same host and port, or the step from http to https on the usual ports.
func sameOrigin(from, to *url.URL) bool {
	if !strings.EqualFold(from.Hostname(), to.Hostname()) {
		return false
	}
	a, b := defaultPort(from), defaultPort(to)
	return a == b && from.Scheme == to.Scheme || from.Scheme == "http" && to.Scheme == "https" && a == "80" && b == "443"
}

// follow sends the request and its redirects.
func (f *Fetcher) follow(ctx context.Context, r *Request, method string, u *url.URL, header http.Header, limit int64) (*Response, error) {
	max := r.MaxRedirects
	if max == 0 {
		max = f.opts.MaxRedirects
	}
	if max == 0 {
		max = defaultRedirects
	}
	body := r.Body
	if method != http.MethodPost {
		body = nil
	}
	guarded, keep := !r.Trusted, true
	visited := map[string]bool{method + " " + u.String(): true}
	for hop := 0; ; hop++ {
		res, err := f.send(ctx, r, method, u, header, keep, body, guarded)
		if err != nil {
			return nil, f.classify(ctx, u, err, NetworkError)
		}
		switch res.StatusCode {
		case 301, 302, 303, 307, 308:
		default:
			return f.read(ctx, u, res, method, hop, limit)
		}
		res.Body.Close()
		if f.opts.Record != nil {
			f.opts.Record.add(res, nil)
		}
		location := res.Header.Get("Location")
		if location == "" {
			return nil, failure(RedirectRejected, u, errors.New("no location"))
		}
		if hop >= max {
			return nil, failure(TooManyRedirects, u, nil)
		}
		next, err := u.Parse(location)
		if err != nil {
			return nil, failure(RedirectRejected, u, nil)
		}
		if u.Scheme == "https" && next.Scheme == "http" {
			return nil, failure(RedirectRejected, next, errors.New("https to http"))
		}
		// RFC 9110 15.4: 303, and by practice 301 and 302, turn a POST into a
		// GET; 307 and 308 keep method and body.
		if method == http.MethodPost && res.StatusCode < 307 {
			method, body = http.MethodGet, nil
		}
		if !sameOrigin(u, next) {
			if len(body) > 0 {
				return nil, failure(RedirectRejected, next, errors.New("the body would leave its origin"))
			}
			keep, header = false, nil
		}
		guarded = true
		if err := f.check(next, guarded, r.RequireHTTPS); err != nil {
			var fe *Error
			if errors.As(err, &fe) && fe.Reason == InvalidURL {
				return nil, failure(RedirectRejected, next, fe.Err)
			}
			return nil, err
		}
		key := method + " " + next.String()
		if visited[key] {
			return nil, failure(RedirectRejected, next, errors.New("loop"))
		}
		visited[key] = true
		u = next
	}
}

func (f *Fetcher) send(ctx context.Context, r *Request, method string, u *url.URL, header http.Header, keep bool, body []byte, guarded bool) (*http.Response, error) {
	target := *u
	target.Fragment, target.RawFragment = "", ""
	var reader io.Reader
	if len(body) > 0 {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target.String(), reader)
	if err != nil {
		return nil, err
	}
	if keep && header != nil {
		maps.Copy(req.Header, header.Clone())
	}
	if req.Header.Get("User-Agent") == "" {
		agent := f.opts.UserAgent
		if agent == "" {
			agent = "onecrypto"
		}
		req.Header.Set("User-Agent", agent)
	}
	if r.Idempotent && method == http.MethodPost {
		// A nil value marks the request replayable and is not sent.
		req.Header["Idempotency-Key"] = nil
	}
	if f.opts.Replay != nil {
		return f.opts.Replay.answer(req, body)
	}
	rt := f.trusted
	if guarded {
		rt = f.guarded
	}
	if rt == nil {
		return nil, &Error{Reason: AddressBlocked, Err: errors.New("the transport cannot be held to the guard")}
	}
	res, err := rt.RoundTrip(req)
	if err == nil && res.Request == nil {
		res.Request = req
	}
	return res, err
}

// classify turns an error of the transport into an *Error.
func (f *Fetcher) classify(ctx context.Context, u *url.URL, err error, otherwise Reason) error {
	var fe *Error
	var ne net.Error
	switch {
	case errors.As(err, &fe):
		return failure(fe.Reason, u, fe.Err)
	case errors.Is(ctx.Err(), context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return failure(Timeout, u, context.DeadlineExceeded)
	case errors.Is(err, io.ErrUnexpectedEOF) && otherwise == TruncatedBody:
		return failure(TruncatedBody, u, err)
	}
	return failure(NetworkError, u, err)
}

func (f *Fetcher) read(ctx context.Context, u *url.URL, res *http.Response, method string, redirects int, limit int64) (*Response, error) {
	defer res.Body.Close()
	out := &Response{Status: res.StatusCode, Header: res.Header, Redirects: redirects}
	if method != http.MethodHead {
		if res.ContentLength > limit {
			return nil, failure(ResponseTooLarge, u, nil)
		}
		// One past the limit shows that there is more; no body is larger than
		// the largest one.
		data, err := io.ReadAll(io.LimitReader(res.Body, min(limit, math.MaxInt64-1)+1))
		if err != nil {
			return nil, f.classify(ctx, u, err, TruncatedBody)
		}
		if int64(len(data)) > limit {
			return nil, failure(ResponseTooLarge, u, nil)
		}
		out.Body = data
	}
	if f.opts.Record != nil {
		f.opts.Record.add(res, out.Body)
	}
	if out.Status < 200 || out.Status > 299 {
		e := failure(HTTPStatus, u, nil)
		e.Status = out.Status
		e.RetryAfter = retryAfter(res.Header.Get("Retry-After"), f.now())
		return out, e
	}
	return out, nil
}

// retryAfter reads Retry-After (RFC 9110 10.2.3), capped at a day.
func retryAfter(v string, now time.Time) time.Duration {
	const day = 24 * time.Hour
	if v == "" {
		return 0
	}
	if strings.TrimLeft(v, "0123456789") == "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n > int64(day/time.Second) {
			return day
		}
		return time.Duration(n) * time.Second
	}
	t, err := http.ParseTime(v)
	if err != nil {
		return 0
	}
	return min(max(t.Sub(now), 0), day)
}
