package tsp

import (
	"context"
	"crypto"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/policy"
)

// Client obtains time-stamps over a transport of the caller's: this package
// opens no connection. Its Timestamp method fits any interface that asks for a
// token over a digest.
type Client struct {
	// Send delivers a request to an authority and returns its response, for
	// example by an HTTP POST of application/timestamp-query (RFC 3161 3.4).
	Send func(ctx context.Context, request []byte) (response []byte, err error)
	// Request adjusts the requests. Its Nonce must be nil, so that each has a
	// fresh one.
	Request RequestOptions
	// Verify judges the responses. Nil checks the signature and that the
	// token answers the request, and decides no trust in the authority.
	Verify *VerifyOptions
}

// Timestamp returns a token over digest, made with h, after checking it
// against the request.
func (c *Client) Timestamp(ctx context.Context, h crypto.Hash, digest []byte) ([]byte, error) {
	if c.Send == nil || c.Request.Nonce != nil {
		return nil, errs.New(errs.ErrFormat, "tsp: a client needs Send, and no fixed nonce")
	}
	request, err := NewRequest(h, digest, &c.Request)
	if err != nil {
		return nil, err
	}
	response, err := c.Send(ctx, request.Raw)
	if err != nil {
		return nil, err
	}
	options := c.Verify
	if options == nil {
		options = &VerifyOptions{SignatureOnly: true}
	}
	if _, err := Verify(response, request, options); err != nil {
		return nil, err
	}
	parsed, err := ParseResponse(response, policy.Limits{})
	if err != nil {
		return nil, err
	}
	return parsed.Token, nil
}
