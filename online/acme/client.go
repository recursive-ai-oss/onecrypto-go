package acme

import (
	"bytes"
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"recursiveai.org/go/onecrypto/online"
	"recursiveai.org/go/onecrypto/online/internal/enroll"
)

// Client speaks ACME to one certification authority with one account key. Set
// DirectoryURL and Key; every other field has a usable zero value. The methods
// may be called concurrently, except those that change the account or its key.
type Client struct {
	// DirectoryURL is the https URL of the directory. It is the caller's
	// choice, so the network guard does not apply to it.
	DirectoryURL string
	// Key signs for the account: RSA of at least 2048 bits, ECDSA P-256,
	// P-384 or P-521, or Ed25519.
	Key crypto.Signer `json:"-"`
	// Account is the URL of the account. NewAccount sets it; set it to use an
	// account that exists.
	Account string
	// Fetcher makes the requests. Nil means a fetcher with the default guard.
	Fetcher *online.Fetcher

	// MaxBadNonceRetries bounds the repeats after a badNonce answer. Zero
	// means 3, negative none.
	MaxBadNonceRetries int
	// MaxIdentifiers bounds the names of one order. Zero means 100.
	MaxIdentifiers int
	// MaxResponseBytes bounds each answer. Zero means 1 MiB.
	MaxResponseBytes int64
	// PollInterval is the wait between two looks at an order or authorization
	// when the server names none. Zero means 2 seconds.
	PollInterval time.Duration
	// MaxWait bounds the polling of one order or authorization. Zero means 90
	// seconds.
	MaxWait time.Duration
	// MaxRetryAfter caps the wait a server asks for. Zero means 30 seconds.
	MaxRetryAfter time.Duration
	// AllowSHA1 accepts certificates signed with SHA-1.
	AllowSHA1 bool

	mu        sync.Mutex
	directory *Directory
	nonces    []string
}

// String shows the name of the type and none of its fields, some of which
// may be secret. A Client is not copied, so the method is that of a pointer.
func (*Client) String() string { return "acme.Client" }

// GoString does the same for %#v.
func (c *Client) GoString() string { return c.String() }

// Directory is what an authority's directory says (RFC 8555 7.1.1).
type Directory struct {
	NewNonce    string `json:"newNonce"`
	NewAccount  string `json:"newAccount"`
	NewOrder    string `json:"newOrder"`
	RevokeCert  string `json:"revokeCert"`
	KeyChange   string `json:"keyChange"`
	RenewalInfo string `json:"renewalInfo"`
	Meta        struct {
		TermsOfService          string   `json:"termsOfService"`
		Website                 string   `json:"website"`
		CAAIdentities           []string `json:"caaIdentities"`
		ExternalAccountRequired bool     `json:"externalAccountRequired"`
	} `json:"meta"`
}

// Problem is a refusal by the authority (RFC 7807, RFC 8555 6.7). It matches
// online.ErrRejected. Type and Detail are the server's words.
type Problem struct {
	Type        string       `json:"type"`
	Detail      string       `json:"detail"`
	Status      int          `json:"status"`
	Subproblems []Subproblem `json:"subproblems"`
}

// Subproblem is the part of a [Problem] about one identifier.
type Subproblem struct {
	Type       string     `json:"type"`
	Detail     string     `json:"detail"`
	Identifier Identifier `json:"identifier"`
}

const problemPrefix = "urn:ietf:params:acme:error:"

// Code is the type without the ACME prefix, such as "badCSR".
func (p *Problem) Code() string { return strings.TrimPrefix(p.Type, problemPrefix) }

// Error returns the type and detail of the problem.
func (p *Problem) Error() string {
	s := "acme: the server refused"
	if p.Status != 0 {
		s += " with status " + strconv.Itoa(p.Status)
	}
	if p.Type != "" {
		s += ": " + enroll.Text(p.Code())
	}
	if p.Detail != "" {
		s += ": " + enroll.Text(p.Detail)
	}
	return s
}

// Is matches online.ErrRejected and, for rateLimited, online.ErrRateLimited.
func (p *Problem) Is(target error) bool {
	return target == online.ErrRejected || target == online.ErrRateLimited && p.Code() == "rateLimited"
}

// Discover reads the directory, once.
func (c *Client) Discover(ctx context.Context) (*Directory, error) {
	c.mu.Lock()
	d := c.directory
	c.mu.Unlock()
	if d != nil {
		return d, nil
	}
	res, err := c.fetch(ctx, &online.Request{URL: c.DirectoryURL, Trusted: true})
	if err != nil {
		return nil, refusal(res, err)
	}
	d, err = parseDirectory(res.Body)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.directory = d
	c.mu.Unlock()
	return d, nil
}

func parseDirectory(data []byte) (*Directory, error) {
	var d Directory
	if err := decode(data, &d, "directory"); err != nil {
		return nil, err
	}
	if d.NewNonce == "" || d.NewAccount == "" || d.NewOrder == "" {
		return nil, enroll.Malformed("acme: the directory lacks newNonce, newAccount or newOrder")
	}
	for _, u := range []string{d.NewNonce, d.NewAccount, d.NewOrder, d.RevokeCert, d.KeyChange, d.RenewalInfo} {
		if u != "" && !isHTTPS(u) {
			return nil, enroll.Malformed("acme: the directory names a URL that is not https")
		}
	}
	return &d, nil
}

func isHTTPS(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil
}

// decode reads one JSON object.
func decode(data []byte, v any, what string) error {
	if t := bytes.TrimLeft(data, " \t\r\n"); len(t) == 0 || t[0] != '{' {
		return enroll.Malformed("acme: " + what + " is not a JSON object")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if err := d.Decode(v); err != nil {
		return enroll.Malformed("acme: the " + what + " cannot be read")
	}
	if _, err := d.Token(); err != io.EOF {
		return enroll.Malformed("acme: data follows the " + what)
	}
	return nil
}

func (c *Client) fetch(ctx context.Context, r *online.Request) (*online.Response, error) {
	r.RequireHTTPS = true
	r.MaxResponseBytes = c.MaxResponseBytes
	if r.MaxResponseBytes <= 0 {
		r.MaxResponseBytes = 1 << 20
	}
	res, err := c.Fetcher.Do(ctx, r)
	if res != nil {
		c.keepNonce(res.Header)
	}
	return res, err
}

// refusal turns an error status into a Problem when the answer holds one.
func refusal(res *online.Response, err error) error {
	var fe *online.Error
	if res == nil || !errors.As(err, &fe) || fe.Reason != online.HTTPStatus {
		return err
	}
	var p Problem
	if decode(res.Body, &p, "problem") != nil || p.Type == "" {
		return err
	}
	p.Status = res.Status
	return &p
}

// keepNonce stores the nonce of an answer. One that is not base64url is
// ignored (RFC 8555 6.5.1).
func (c *Client) keepNonce(h http.Header) {
	n := h.Get("Replay-Nonce")
	if n == "" || len(n) > 512 || !isBase64URL(n) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.nonces) >= 16 {
		c.nonces = c.nonces[1:]
	}
	c.nonces = append(c.nonces, n)
}

func isBase64URL(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '-' || b == '_') {
			return false
		}
	}
	return s != ""
}

func (c *Client) takeNonce() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.nonces) == 0 {
		return ""
	}
	n := c.nonces[len(c.nonces)-1]
	c.nonces = c.nonces[:len(c.nonces)-1]
	return n
}

func (c *Client) nonce(ctx context.Context, d *Directory) (string, error) {
	if n := c.takeNonce(); n != "" {
		return n, nil
	}
	res, err := c.fetch(ctx, &online.Request{Method: http.MethodHead, URL: d.NewNonce})
	if err != nil {
		return "", refusal(res, err)
	}
	if n := c.takeNonce(); n != "" {
		return n, nil
	}
	return "", enroll.Malformed("acme: the server gave no usable nonce")
}

// signed describes one POST.
type signed struct {
	url string
	// payload is marshalled to JSON; nil makes a POST-as-GET.
	payload any
	// key signs with its own JWK in the header in place of the account.
	key    crypto.Signer
	accept string
}

// post signs and sends, repeating after badNonce (RFC 8555 6.5).
func (c *Client) post(ctx context.Context, s signed) (*online.Response, error) {
	d, err := c.Discover(ctx)
	if err != nil {
		return nil, err
	}
	if !isHTTPS(s.url) {
		return nil, enroll.Malformed("acme: the server named a URL that is not https")
	}
	var payload []byte
	if s.payload != nil {
		if payload, err = json.Marshal(s.payload); err != nil {
			return nil, err
		}
	}
	key, kid := s.key, ""
	if key == nil {
		key, kid = c.Key, c.Account
		if kid == "" && s.url != d.NewAccount {
			return nil, enroll.Unsupported("acme: the client has no account")
		}
		if s.url == d.NewAccount {
			kid = ""
		}
	}
	retries := c.MaxBadNonceRetries
	if retries == 0 {
		retries = 3
	}
	header := http.Header{"Content-Type": {"application/jose+json"}}
	if s.accept != "" {
		header.Set("Accept", s.accept)
	}
	for attempt := 0; ; attempt++ {
		nonce, err := c.nonce(ctx, d)
		if err != nil {
			return nil, err
		}
		body, err := signJWS(key, kid, nonce, s.url, payload)
		if err != nil {
			return nil, err
		}
		res, err := c.fetch(ctx, &online.Request{Method: http.MethodPost, URL: s.url, Body: body, Header: header,
			MaxRedirects: -1})
		if err == nil {
			return res, nil
		}
		err = refusal(res, err)
		var p *Problem
		if errors.As(err, &p) && p.Code() == "badNonce" && attempt < retries {
			continue
		}
		return nil, err
	}
}

// retryWait is how long to wait before looking again.
func (c *Client) retryWait(h http.Header) time.Duration {
	wait := c.PollInterval
	if wait <= 0 {
		wait = 2 * time.Second
	}
	if d, ok := enroll.RetryAfter(h, time.Now()); ok && d > 0 {
		limit := c.MaxRetryAfter
		if limit <= 0 {
			limit = 30 * time.Second
		}
		wait = min(d, limit)
	}
	return wait
}

func (c *Client) newPoll() *enroll.Poll {
	total := c.MaxWait
	if total <= 0 {
		total = 90 * time.Second
	}
	return enroll.NewPoll(total)
}
