package scep_test

import (
	"context"
	"crypto"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"time"

	"recursiveai.org/go/onecrypto/online/scep"
	"recursiveai.org/go/onecrypto/pkix"
)

func ExampleEnroll() {
	// The fingerprint of the authority's certificate, from its operator.
	fingerprint, _ := hex.DecodeString("2b2aadb340e009256e2abb0a652348b1de191b0a72e92caf5d4985e3328394c2")
	c := &scep.Client{URL: "http://ca.example/scep", Fingerprint: fingerprint,
		// SCEP servers expect RSA PKCS #1 v1.5 key transport.
		AllowPKCS1v15: true}
	get := func(ctx context.Context) error {
		got, err := scep.Enroll(ctx, c, "CN=device.example", "one-time password")
		var pending *scep.PendingError
		if errors.As(err, &pending) {
			// Keep pending.Key and poll with pending.Transaction later.
			return err
		}
		if err == nil {
			_, _, _ = got.Certificate, got.Chain, got.Key
		}
		return err
	}
	_ = get // Calling it contacts the server.
	fmt.Println(c.AllowPKCS1v15)
	// Output: true
}

// A request the caller made, and the wait for an authority that does not
// issue at once.
func ExampleClient_Enroll() {
	enroll := func(ctx context.Context, c *scep.Client, csr []byte, key crypto.Signer) (*scep.Response, error) {
		r, err := c.Enroll(ctx, csr, key)
		var pending *scep.PendingError
		for errors.As(err, &pending) {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Minute):
			}
			r, err = c.Poll(ctx, pending.Transaction)
		}
		return r, err
	}
	_ = enroll // Calling it contacts the server.
	fmt.Println((&scep.PendingError{}).Error())
	// Output: scep: the request is pending
}

func ExampleClient_Renew() {
	renew := func(ctx context.Context, c *scep.Client, csr []byte, current *pkix.Certificate, key crypto.Signer) (*scep.Response, error) {
		return c.Renew(ctx, csr, current, key)
	}
	_ = renew // Calling it contacts the server.
	fmt.Println((&scep.StatusError{FailInfo: "bad-request"}).Error())
	// Output: scep: the authority refused: bad-request
}

func ExampleClient_GetCertificate() {
	get := func(ctx context.Context, c *scep.Client, serial *big.Int, own *pkix.Certificate, key crypto.Signer) (*pkix.Certificate, []byte, error) {
		r, err := c.GetCertificate(ctx, serial, own, key)
		if err != nil {
			return nil, nil, err
		}
		list, err := c.GetCRL(ctx, serial, own, key)
		if err != nil {
			return nil, nil, err
		}
		return r.Certificate, list.CRL, nil // The list is still to be verified.
	}
	_ = get // Calling it contacts the server.
	fmt.Println((&scep.Response{}).CRL == nil)
	// Output: true
}

func ExampleClient_CACertificates() {
	c := &scep.Client{URL: "http://ca.example/scep"}
	ask := func(ctx context.Context) error {
		capabilities, err := c.Capabilities(ctx)
		if err != nil {
			return err
		}
		certs, err := c.CACertificates(ctx) // Believed as they come: no Fingerprint is set.
		_, _ = capabilities, certs
		return err
	}
	_ = ask // Calling it contacts the server.
	fmt.Println(c.AllowPKCS1v15)
	// Output: false
}
