package scep

import (
	"context"
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto"
)

func TestSHA1Reply(t *testing.T) {
	csr, key := request(t)
	c := client(t, fault{sha1: true})
	if r, err := c.Enroll(context.Background(), csr, key); r != nil || !errors.Is(err, onecrypto.ErrPolicy) {
		t.Fatal(r, err)
	}
	c.AllowSHA1 = true
	if r, err := c.Enroll(context.Background(), csr, key); err != nil || r.Certificate == nil {
		t.Fatal(r, err)
	}
}
