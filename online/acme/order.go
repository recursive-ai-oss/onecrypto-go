package acme

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"strings"

	"recursiveai.org/go/onecrypto/online"
	"recursiveai.org/go/onecrypto/online/internal/enroll"
)

// Identifier is a name a certificate is wanted for.
type Identifier struct {
	// Type is "dns" or "ip".
	Type  string `json:"type"`
	Value string `json:"value"`
}

// Identifiers makes identifiers from host names and IP addresses.
func Identifiers(names ...string) []Identifier {
	out := make([]Identifier, len(names))
	for i, n := range names {
		if _, err := netip.ParseAddr(n); err == nil {
			out[i] = Identifier{Type: "ip", Value: n}
		} else {
			out[i] = Identifier{Type: "dns", Value: n}
		}
	}
	return out
}

// key is the form under which two identifiers are the same.
func (id Identifier) key() string {
	if id.Type == "ip" {
		if a, err := netip.ParseAddr(id.Value); err == nil {
			return "ip:" + a.String()
		}
	}
	return id.Type + ":" + strings.ToLower(id.Value)
}

// Order is a request for a certificate (RFC 8555 7.1.3).
type Order struct {
	URL            string       `json:"-"`
	Status         string       `json:"status"`
	Expires        string       `json:"expires"`
	Identifiers    []Identifier `json:"identifiers"`
	Authorizations []string     `json:"authorizations"`
	Finalize       string       `json:"finalize"`
	Certificate    string       `json:"certificate"`
	Error          *Problem     `json:"error"`
}

// Authorization is the authority's demand that control of one identifier be
// shown (RFC 8555 7.1.4).
type Authorization struct {
	URL        string      `json:"-"`
	Status     string      `json:"status"`
	Identifier Identifier  `json:"identifier"`
	Wildcard   bool        `json:"wildcard"`
	Challenges []Challenge `json:"challenges"`
}

// Challenge is one way of showing control (RFC 8555 8).
type Challenge struct {
	Type   string   `json:"type"`
	URL    string   `json:"url"`
	Status string   `json:"status"`
	Token  string   `json:"token"`
	Error  *Problem `json:"error"`
}

// The challenge types the library answers.
const (
	HTTP01    = "http-01"
	DNS01     = "dns-01"
	TLSALPN01 = "tls-alpn-01"
)

// Solution is what has to be published to answer a challenge.
type Solution struct {
	Identifier Identifier
	Type       string
	// KeyAuthorization is the token joined to the account key's thumbprint.
	KeyAuthorization string
	// HTTPPath and HTTPBody are for http-01: the body is served at the path on
	// port 80 (RFC 8555 8.3).
	HTTPPath, HTTPBody string
	// DNSName and DNSValue are for dns-01: a TXT record (RFC 8555 8.4).
	DNSName, DNSValue string
	// ALPNDigest is for tls-alpn-01: the value of the acmeIdentifier extension,
	// in hex, of the certificate served for the "acme-tls/1" protocol (RFC
	// 8737 3).
	ALPNDigest string
}

// Solve works out what answers challenge for the identifier of authorization
// a. The token of the server is checked to be base64url, so it is safe as the
// last part of a path or file name.
func (c *Client) Solve(a *Authorization, challenge *Challenge) (Solution, error) {
	s := Solution{Identifier: a.Identifier, Type: challenge.Type}
	if len(challenge.Token) > 512 || !isBase64URL(challenge.Token) {
		return s, enroll.Malformed("acme: a challenge token is not base64url text")
	}
	thumb, err := c.Thumbprint()
	if err != nil {
		return s, err
	}
	s.KeyAuthorization = challenge.Token + "." + thumb
	sum := sha256.Sum256([]byte(s.KeyAuthorization))
	switch challenge.Type {
	case HTTP01:
		s.HTTPPath = "/.well-known/acme-challenge/" + challenge.Token
		s.HTTPBody = s.KeyAuthorization
	case DNS01:
		if a.Identifier.Type != "dns" {
			return s, enroll.Unsupported("acme: dns-01 is for DNS names only")
		}
		s.DNSName = "_acme-challenge." + strings.TrimPrefix(a.Identifier.Value, "*.")
		s.DNSValue = b64.EncodeToString(sum[:])
	case TLSALPN01:
		s.ALPNDigest = hex.EncodeToString(sum[:])
	default:
		return s, enroll.Unsupported("acme: the challenge type is not http-01, dns-01 or tls-alpn-01")
	}
	return s, nil
}

const maxChallenges = 32

// NewOrder asks for a certificate over ids. replaces, if not empty, is the
// [CertificateID] of the certificate this one renews (RFC 9773 5).
func (c *Client) NewOrder(ctx context.Context, ids []Identifier, replaces string) (*Order, error) {
	if err := c.checkIdentifiers(ids); err != nil {
		return nil, err
	}
	d, err := c.Discover(ctx)
	if err != nil {
		return nil, err
	}
	req := struct {
		Identifiers []Identifier `json:"identifiers"`
		Replaces    string       `json:"replaces,omitempty"`
	}{ids, replaces}
	res, err := c.post(ctx, signed{url: d.NewOrder, payload: req})
	if err != nil {
		return nil, err
	}
	location := res.Header.Get("Location")
	if !isHTTPS(location) {
		return nil, enroll.Malformed("acme: the answer does not say where the order is")
	}
	o, err := c.readOrder(res, location)
	if err != nil {
		return nil, err
	}
	if !sameIdentifiers(o.Identifiers, ids) {
		return nil, enroll.Unverified("acme: the order is for other identifiers than those asked for")
	}
	return o, nil
}

func (c *Client) checkIdentifiers(ids []Identifier) error {
	limit := c.MaxIdentifiers
	if limit <= 0 {
		limit = 100
	}
	if len(ids) == 0 {
		return enroll.Unsupported("acme: no identifiers")
	}
	if len(ids) > limit {
		return enroll.Limit("acme: too many identifiers")
	}
	return nil
}

func sameIdentifiers(a, b []Identifier) bool {
	set := func(ids []Identifier) map[string]bool {
		m := make(map[string]bool, len(ids))
		for _, id := range ids {
			m[id.key()] = true
		}
		return m
	}
	x, y := set(a), set(b)
	if len(x) != len(y) {
		return false
	}
	for k := range x {
		if !y[k] {
			return false
		}
	}
	return true
}

func (c *Client) readOrder(res *online.Response, url string) (*Order, error) {
	o, err := parseOrder(res.Body)
	if err != nil {
		return nil, err
	}
	limit := c.MaxIdentifiers
	if limit <= 0 {
		limit = 100
	}
	if len(o.Identifiers) > limit || len(o.Authorizations) > limit {
		return nil, enroll.Limit("acme: the order holds too many identifiers or authorizations")
	}
	o.URL = url
	return o, nil
}

func parseOrder(data []byte) (*Order, error) {
	var o Order
	if err := decode(data, &o, "order"); err != nil {
		return nil, err
	}
	switch o.Status {
	case "pending", "ready", "processing", "valid", "invalid":
	default:
		return nil, enroll.Malformed("acme: the order has no known status")
	}
	return &o, nil
}

// GetOrder reads the order at url.
func (c *Client) GetOrder(ctx context.Context, url string) (*Order, error) {
	res, err := c.post(ctx, signed{url: url})
	if err != nil {
		return nil, err
	}
	return c.readOrder(res, url)
}

func parseAuthorization(data []byte) (*Authorization, error) {
	var a Authorization
	if err := decode(data, &a, "authorization"); err != nil {
		return nil, err
	}
	switch a.Status {
	case "pending", "valid", "invalid", "deactivated", "expired", "revoked":
	default:
		return nil, enroll.Malformed("acme: the authorization has no known status")
	}
	if a.Identifier.Value == "" || len(a.Challenges) > maxChallenges {
		return nil, enroll.Malformed("acme: the authorization lacks its identifier or has too many challenges")
	}
	return &a, nil
}

// GetAuthorization reads the authorization at url.
func (c *Client) GetAuthorization(ctx context.Context, url string) (*Authorization, error) {
	a, _, err := c.authorization(ctx, url)
	return a, err
}

func (c *Client) authorization(ctx context.Context, url string) (*Authorization, *online.Response, error) {
	res, err := c.post(ctx, signed{url: url})
	if err != nil {
		return nil, nil, err
	}
	a, err := parseAuthorization(res.Body)
	if err != nil {
		return nil, nil, err
	}
	a.URL = url
	return a, res, nil
}

// Accept tells the authority that the answer to the challenge at url is
// published (RFC 8555 7.5.1).
func (c *Client) Accept(ctx context.Context, url string) error {
	_, err := c.post(ctx, signed{url: url, payload: struct{}{}})
	return err
}

// WaitAuthorization looks at the authorization until it is no longer pending.
// The result may be invalid; that is not an error.
func (c *Client) WaitAuthorization(ctx context.Context, url string) (*Authorization, error) {
	for poll := c.newPoll(); ; {
		a, res, err := c.authorization(ctx, url)
		if err != nil {
			return nil, err
		}
		if a.Status != "pending" {
			return a, nil
		}
		if err := poll.Wait(ctx, c.retryWait(res.Header)); err != nil {
			return nil, err
		}
	}
}

// waitOrder looks at the order until done says so.
func (c *Client) waitOrder(ctx context.Context, url string, done func(*Order) bool) (*Order, error) {
	for poll := c.newPoll(); ; {
		res, err := c.post(ctx, signed{url: url})
		if err != nil {
			return nil, err
		}
		o, err := c.readOrder(res, url)
		if err != nil {
			return nil, err
		}
		if o.Status == "invalid" {
			return o, orderError(o)
		}
		if done(o) {
			return o, nil
		}
		if err := poll.Wait(ctx, c.retryWait(res.Header)); err != nil {
			return nil, err
		}
	}
}

func orderError(o *Order) error {
	if o.Error != nil {
		return o.Error
	}
	return &Problem{Detail: "the order is invalid"}
}

// Finalize sends the PKCS #10 request csr for a ready order and waits until
// the certificate is issued (RFC 8555 7.4).
func (c *Client) Finalize(ctx context.Context, o *Order, csr []byte) (*Order, error) {
	res, err := c.post(ctx, signed{url: o.Finalize, payload: map[string]string{"csr": b64.EncodeToString(csr)}})
	if err != nil {
		return nil, err
	}
	done, err := c.readOrder(res, o.URL)
	if err != nil {
		return nil, err
	}
	switch done.Status {
	case "valid":
		return done, nil
	case "invalid":
		return done, orderError(done)
	}
	poll := c.newPoll()
	if err := poll.Wait(ctx, c.retryWait(res.Header)); err != nil {
		return nil, err
	}
	// The order was accepted: it is polled from here, not finalized again.
	return c.waitOrder(ctx, o.URL, func(o *Order) bool { return o.Status == "valid" })
}
