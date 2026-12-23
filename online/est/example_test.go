package est_test

import (
	"context"
	"errors"
	"fmt"

	"recursiveai.org/go/onecrypto/online/est"
)

func ExampleEnroll() {
	c := &est.Client{URL: "https://ca.example/.well-known/est", Authorization: "Basic ZGV2aWNlOnNlY3JldA=="}
	get := func(ctx context.Context) error {
		got, err := est.Enroll(ctx, c, "device.example")
		var pending *est.PendingError
		if errors.As(err, &pending) {
			// Keep pending.Key; send pending.Request again later.
			return err
		}
		if err == nil {
			_, _, _ = got.Certificate, got.Chain, got.Key
		}
		return err
	}
	_ = get // Calling it contacts the server.
	fmt.Println(c.URL)
	// Output: https://ca.example/.well-known/est
}

func ExampleClient_CACertificates() {
	c := &est.Client{URL: "https://ca.example/.well-known/est"}
	get := func(ctx context.Context) error {
		certs, err := c.CACertificates(ctx) // Offered, not yet trusted.
		if err != nil {
			return err
		}
		attributes, err := c.CSRAttributes(ctx) // What a request should carry.
		_, _ = certs, attributes
		return err
	}
	_ = get // Calling it contacts the server.
	fmt.Println(c.URL)
	// Output: https://ca.example/.well-known/est
}

func ExampleClient_Enroll() {
	c := &est.Client{URL: "https://ca.example/.well-known/est", Authorization: "Basic ZGV2aWNlOnNlY3JldA=="}
	enroll := func(ctx context.Context, csr []byte) (*est.Response, error) {
		r, err := c.Enroll(ctx, csr)
		var pending *est.PendingError
		if errors.As(err, &pending) {
			// Send pending.Request again after pending.RetryAfter.
		}
		return r, err
	}
	_ = enroll // Calling it contacts the server.
	fmt.Println(c.AllowInsecureHTTP)
	// Output: false
}

// Renewal is authenticated by the current certificate, through the TLS client
// certificate of Client.Fetcher.
func ExampleClient_Reenroll() {
	renew := func(ctx context.Context, c *est.Client, csr []byte) (*est.Response, error) {
		return c.Reenroll(ctx, csr)
	}
	_ = renew // Calling it contacts the server.
	fmt.Println((&est.PendingError{}).RetryAfter)
	// Output: 0s
}

func ExampleClient_ServerKeyGen() {
	generate := func(ctx context.Context, c *est.Client, csr []byte) (privateKey []byte, err error) {
		// A nil recipient asks for the key protected by TLS alone.
		r, err := c.ServerKeyGen(ctx, csr, nil)
		if err != nil {
			return nil, err
		}
		return r.PrivateKey, nil // PKCS #8, matching r.Certificate.
	}
	_ = generate // Calling it contacts the server.
	fmt.Println((&est.KeyResponse{}).Encrypted)
	// Output: false
}
