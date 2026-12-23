package acme

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/netip"
	"net/url"
	"strings"

	"recursiveai.org/go/onecrypto/online/internal/enroll"
	"recursiveai.org/go/onecrypto/pkix"
)

// Solver publishes the answers to challenges. Present must not return before
// the answer can be seen by the authority. CleanUp is called once for every
// Present that succeeded, also after a failure.
type Solver interface {
	Present(ctx context.Context, s Solution) error
	CleanUp(ctx context.Context, s Solution) error
}

// Authorized is what Authorize did about one authorization. Solution is zero
// when the authorization was already valid.
type Authorized struct {
	Authorization *Authorization
	Solution      Solution
}

// Authorize answers every pending authorization of the order with challenges
// of the given type, "" meaning http-01, and waits for each. An authorization
// for a name that is not in the order is refused before the solver sees it
// (RFC 8555 7.1.4), and a wildcard is answered with dns-01 only. A failed
// authorization is returned as its [*Problem], together with the results so
// far.
func (c *Client) Authorize(ctx context.Context, o *Order, challengeType string, solver Solver) ([]Authorized, error) {
	if solver == nil {
		return nil, enroll.Unsupported("acme: no solver")
	}
	if challengeType == "" {
		challengeType = HTTP01
	}
	ordered := make(map[string]bool, len(o.Identifiers))
	for _, id := range o.Identifiers {
		ordered[id.key()] = true
	}
	var out []Authorized
	for _, url := range o.Authorizations {
		a, err := c.GetAuthorization(ctx, url)
		if err != nil {
			return out, err
		}
		name := a.Identifier
		if a.Wildcard {
			// RFC 8555 7.1.4: the identifier of a wildcard authorization is the
			// base name.
			name.Value = "*." + name.Value
		}
		if !ordered[name.key()] {
			return out, enroll.Unverified("acme: an authorization is for a name that was not ordered")
		}
		switch a.Status {
		case "valid":
			out = append(out, Authorized{Authorization: a})
			continue
		case "pending":
		default:
			out = append(out, Authorized{Authorization: a})
			return out, authorizationError(a)
		}
		if a.Wildcard && challengeType != DNS01 {
			return out, enroll.Unsupported("acme: a wildcard name can only be shown with dns-01")
		}
		var challenge *Challenge
		for i := range a.Challenges {
			if a.Challenges[i].Type == challengeType {
				challenge = &a.Challenges[i]
				break
			}
		}
		if challenge == nil {
			return out, enroll.Unsupported("acme: the authority offers no challenge of the wanted type")
		}
		solution, err := c.Solve(a, challenge)
		if err != nil {
			return out, err
		}
		done, err := c.answer(ctx, url, challenge.URL, solution, solver)
		if err != nil {
			return out, err
		}
		out = append(out, Authorized{Authorization: done, Solution: solution})
		if done.Status != "valid" {
			return out, authorizationError(done)
		}
	}
	return out, nil
}

func (c *Client) answer(ctx context.Context, authz, challenge string, s Solution, solver Solver) (a *Authorization, err error) {
	if err := solver.Present(ctx, s); err != nil {
		return nil, err
	}
	defer func() {
		if cerr := solver.CleanUp(context.WithoutCancel(ctx), s); cerr != nil && err == nil {
			err = cerr
		}
	}()
	if err := c.Accept(ctx, challenge); err != nil {
		return nil, err
	}
	return c.WaitAuthorization(ctx, authz)
}

func authorizationError(a *Authorization) error {
	for _, ch := range a.Challenges {
		if ch.Error != nil {
			return ch.Error
		}
	}
	return &Problem{Detail: "the authorization is " + a.Status}
}

// Expected is what a downloaded certificate must carry. Nil fields are not
// checked.
type Expected struct {
	// PublicKey is the SubjectPublicKeyInfo the certificate must hold.
	PublicKey []byte
	// Identifiers are the names it must carry, no more and no fewer.
	Identifiers []Identifier
}

// Chain is a certificate chain as downloaded, the issued certificate first.
type Chain []*x509.Certificate

const maxChain = 10

// Download reads the chain at certificateURL, the certificate URL of a valid order, and
// checks its first certificate against want. With alternates, the other chains
// the server links to (RFC 8555 7.4.2) are read and checked the same way.
// Nothing here says the chain is trusted.
func (c *Client) Download(ctx context.Context, certificateURL string, want Expected, alternates bool) (Chain, []Chain, error) {
	res, err := c.post(ctx, signed{url: certificateURL, accept: "application/pem-certificate-chain"})
	if err != nil {
		return nil, nil, err
	}
	chain, err := c.checkChain(res.Body, want)
	if err != nil || !alternates {
		return chain, nil, err
	}
	var others []Chain
	for _, link := range alternateLinks(res.Header.Values("Link"), certificateURL) {
		res, err := c.post(ctx, signed{url: link, accept: "application/pem-certificate-chain"})
		if err != nil {
			return nil, nil, err
		}
		other, err := c.checkChain(res.Body, want)
		if err != nil {
			return nil, nil, err
		}
		others = append(others, other)
	}
	return chain, others, nil
}

// alternateLinks reads the rel="alternate" targets of Link fields (RFC 8288),
// at most five. A relative target is resolved against self (RFC 8288 3.1).
func alternateLinks(values []string, self string) []string {
	var out []string
	seen := map[string]bool{self: true}
	base, _ := url.Parse(self)
	for _, v := range values {
		for len(out) < 5 {
			start := strings.IndexByte(v, '<')
			if start < 0 {
				break
			}
			end := strings.IndexByte(v[start:], '>')
			if end < 0 {
				break
			}
			target := v[start+1 : start+end]
			v = v[start+end+1:]
			if ref, err := url.Parse(target); err == nil && base != nil {
				target = base.ResolveReference(ref).String()
			}
			params := v
			if next := strings.IndexByte(params, '<'); next >= 0 {
				params = params[:next]
			}
			params = strings.ReplaceAll(strings.ToLower(params), " ", "")
			if (strings.Contains(params, `rel="alternate"`) || strings.Contains(params, "rel=alternate")) && !seen[target] {
				seen[target] = true
				out = append(out, target)
			}
		}
	}
	return out
}

// parseChain reads a PEM chain that holds certificates and nothing else (RFC
// 8555 9.1, 11.4).
func parseChain(data []byte) (Chain, error) {
	var chain Chain
	rest := data
	for {
		rest = bytes.TrimLeft(rest, " \t\r\n")
		if len(rest) == 0 {
			break
		}
		if !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
			return nil, enroll.Malformed("acme: the chain holds more than PEM certificates")
		}
		block, after := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, enroll.Malformed("acme: the chain holds something other than certificates")
		}
		if len(chain) == maxChain {
			return nil, enroll.Limit("acme: the chain holds too many certificates")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, enroll.Malformed("acme: a certificate of the chain cannot be read")
		}
		chain = append(chain, cert)
		rest = after
	}
	if len(chain) == 0 {
		return nil, enroll.Malformed("acme: the chain is empty")
	}
	return chain, nil
}

func (c *Client) checkChain(data []byte, want Expected) (Chain, error) {
	chain, err := parseChain(data)
	if err != nil {
		return nil, err
	}
	leaf := chain[0]
	parsed, err := pkix.ParseCertificate(leaf.Raw, nil)
	if err != nil {
		return nil, err
	}
	if err := enroll.CheckAlgorithm(parsed.SignatureAlgorithm, c.AllowSHA1); err != nil {
		return nil, err
	}
	if want.PublicKey != nil && string(leaf.RawSubjectPublicKeyInfo) != string(want.PublicKey) {
		return nil, enroll.Unverified("acme: the certificate does not hold the requested public key")
	}
	if want.Identifiers != nil {
		var names []Identifier
		for _, n := range leaf.DNSNames {
			names = append(names, Identifier{"dns", n})
		}
		for _, ip := range leaf.IPAddresses {
			names = append(names, Identifier{"ip", ip.String()})
		}
		if len(leaf.EmailAddresses) != 0 || len(leaf.URIs) != 0 || !sameIdentifiers(names, want.Identifiers) {
			return nil, enroll.Unverified("acme: the certificate does not carry exactly the requested names")
		}
		if cn := leaf.Subject.CommonName; cn != "" {
			id := Identifiers(cn)[0].key()
			found := false
			for _, n := range want.Identifiers {
				found = found || n.key() == id
			}
			if !found {
				return nil, enroll.Unverified("acme: the certificate's common name was not requested")
			}
		}
	}
	return chain, nil
}

// Request is what [Client.Obtain] is asked for.
type Request struct {
	Identifiers []Identifier
	// Key is the key of the certificate. It must not be the account key (RFC
	// 8555 11.1).
	Key crypto.Signer `json:"-"`
	// CSR, when set, is the DER certificate request to send, for a key that
	// crypto/x509 writes no requests for, such as a post-quantum one. It takes
	// the place of Key, which may then be nil. It must ask for the Identifiers,
	// and the certificate must hold its public key.
	CSR []byte
	// Challenge is the challenge type, "" meaning http-01.
	Challenge string
	Solver    Solver
	// Alternates asks for the other chains as well.
	Alternates bool
	// Replaces is the [CertificateID] of the certificate being renewed.
	Replaces string
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (Request) String() string { return "acme.Request" }

// GoString does the same for %#v.
func (v Request) GoString() string { return v.String() }

// Result is an issued certificate. The chain is not validated.
type Result struct {
	Chain      Chain
	Alternates []Chain
	// Order is the URL of the order.
	Order string
}

// Obtain orders a certificate over the identifiers for the key of r, answers
// the challenges, finalizes and downloads. The client must have an account.
func (c *Client) Obtain(ctx context.Context, r *Request) (*Result, error) {
	if r == nil || r.Key == nil && r.CSR == nil || r.Solver == nil {
		return nil, enroll.Unsupported("acme: a request needs identifiers, a key and a solver")
	}
	if c.Key != nil {
		if a, ok := c.Key.Public().(interface{ Equal(crypto.PublicKey) bool }); ok && r.Key != nil && a.Equal(r.Key.Public()) {
			return nil, enroll.Unsupported("acme: the certificate key must not be the account key")
		}
	}
	template := &x509.CertificateRequest{}
	for _, id := range r.Identifiers {
		switch id.Type {
		case "dns":
			template.DNSNames = append(template.DNSNames, id.Value)
		case "ip":
			a, err := netip.ParseAddr(id.Value)
			if err != nil || a.Zone() != "" {
				return nil, enroll.Unsupported("acme: an ip identifier is not an address")
			}
			template.IPAddresses = append(template.IPAddresses, net.IP(a.AsSlice()))
		default:
			return nil, enroll.Unsupported("acme: an identifier type is neither dns nor ip")
		}
	}
	csr, spki, err := r.certificateRequest(template)
	if err != nil {
		return nil, err
	}
	// The same for a key that arrives in a request (RFC 8555 11.1).
	if r.CSR != nil && c.Key != nil {
		if account, err := x509.MarshalPKIXPublicKey(c.Key.Public()); err == nil && bytes.Equal(account, spki) {
			return nil, enroll.Unsupported("acme: the certificate key must not be the account key")
		}
	}
	o, err := c.NewOrder(ctx, r.Identifiers, r.Replaces)
	if err != nil {
		return nil, err
	}
	if o.Status == "pending" {
		if _, err := c.Authorize(ctx, o, r.Challenge, r.Solver); err != nil {
			return nil, err
		}
	}
	if o.Status != "valid" {
		if o.Status != "ready" {
			if o, err = c.waitOrder(ctx, o.URL, func(o *Order) bool { return o.Status != "pending" }); err != nil {
				return nil, err
			}
		}
		if o.Status == "ready" {
			if o, err = c.Finalize(ctx, o, csr); err != nil {
				return nil, err
			}
		} else if o, err = c.waitOrder(ctx, o.URL, func(o *Order) bool { return o.Status == "valid" }); err != nil {
			return nil, err
		}
	}
	chain, others, err := c.Download(ctx, o.Certificate, Expected{PublicKey: spki, Identifiers: r.Identifiers}, r.Alternates)
	if err != nil {
		return nil, err
	}
	return &Result{Chain: chain, Alternates: others, Order: o.URL}, nil
}

// certificateRequest returns the request to send and the public key that the
// certificate must then hold.
func (r *Request) certificateRequest(template *x509.CertificateRequest) (csr, spki []byte, err error) {
	if r.CSR != nil {
		parsed, err := pkix.ParseRequest(r.CSR, nil)
		if err != nil {
			return nil, nil, err
		}
		return r.CSR, parsed.PublicKey.Raw, nil
	}
	if csr, err = x509.CreateCertificateRequest(rand.Reader, template, r.Key); err != nil {
		return nil, nil, enroll.Unsupported("acme: no request can be made with the certificate key")
	}
	if spki, err = x509.MarshalPKIXPublicKey(r.Key.Public()); err != nil {
		return nil, nil, enroll.Unsupported("acme: the certificate key is of no supported type")
	}
	return csr, spki, nil
}
