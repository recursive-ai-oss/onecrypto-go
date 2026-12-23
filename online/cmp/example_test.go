package cmp_test

import (
	"context"
	"crypto"
	"errors"
	"fmt"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/online/cmp"
	"recursiveai.org/go/onecrypto/pkix"
)

func ExampleEnroll() {
	c := &cmp.Client{URL: "http://ca.example/pkix/", Protection: cmp.Protection{
		Secret: []byte("a long random shared secret"), KeyID: []byte("device-42")}}
	get := func(ctx context.Context) error {
		got, err := cmp.Enroll(ctx, c, "CN=device.example")
		var pending *cmp.PendingError
		if errors.As(err, &pending) {
			// Keep pending.Key and call c.Poll with pending.Transaction later.
			return err
		}
		if err == nil {
			_, _, _ = got.Certificate, got.Chain, got.Key
		}
		return err
	}
	_ = get // Calling it contacts the server.
	fmt.Println(cmp.GrantedWithModifications)
	// Output: granted-with-modifications
}

func ExampleClient_Initialize() {
	first := func(ctx context.Context, c *cmp.Client, key crypto.Signer, subject pkix.Name) (*cmp.Response, error) {
		return c.Initialize(ctx, &cmp.Request{Key: key, Subject: subject})
	}
	_ = first // Calling it contacts the server.
	fmt.Println(cmp.Accepted)
	// Output: accepted
}

// Further certificates are asked for by a client that signs with the one it
// has.
func ExampleClient_Certify() {
	another := func(ctx context.Context, c *cmp.Client, key crypto.Signer, subject pkix.Name) (*cmp.Response, error) {
		return c.Certify(ctx, &cmp.Request{Key: key, Subject: subject})
	}
	_ = another // Calling it contacts the server.
	fmt.Println(cmp.BodyCR)
	// Output: 2
}

func ExampleClient_UpdateKey() {
	update := func(ctx context.Context, c *cmp.Client, newKey crypto.Signer, current *pkix.Certificate) (*cmp.Response, error) {
		return c.UpdateKey(ctx, &cmp.Request{Key: newKey, Subject: current.Subject, OldCertificate: current})
	}
	_ = update // Calling it contacts the server.
	fmt.Println(cmp.BodyKUR)
	// Output: 7
}

func ExampleClient_CertifyRequest() {
	certify := func(ctx context.Context, c *cmp.Client, csr []byte) (*cmp.Response, error) {
		return c.CertifyRequest(ctx, csr) // A PKCS #10 request.
	}
	_ = certify // Calling it contacts the server.
	fmt.Println(cmp.BodyP10CR)
	// Output: 4
}

func ExampleClient_Revoke() {
	revoke := func(ctx context.Context, c *cmp.Client, cert *pkix.Certificate) error {
		_, err := c.Revoke(ctx, cert, pkix.ReasonKeyCompromise)
		return err
	}
	_ = revoke // Calling it contacts the server.
	fmt.Println(cmp.BodyRR)
	// Output: 11
}

// Parse reads a message without judging its protection.
func ExampleParse() {
	_, err := cmp.Parse([]byte("not a message"))
	fmt.Println(errors.Is(err, onecrypto.ErrFormat))
	// Output: true
}

func ExampleClient_Poll() {
	poll := func(ctx context.Context, c *cmp.Client, pending *cmp.PendingError) (*cmp.Response, error) {
		return c.Poll(ctx, pending.Transaction)
	}
	_ = poll // Calling it contacts the server.
	fmt.Println((&cmp.PendingError{}).Error())
	// Output: cmp: the request is pending
}
