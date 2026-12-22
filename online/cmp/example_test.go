package cmp_test

import (
	"context"
	"fmt"

	"recursiveai.org/go/onecrypto/online/cmp"
)

func ExampleEnroll() {
	c := &cmp.Client{URL: "http://ca.example/pkix/", Protection: cmp.Protection{
		Secret: []byte("a long random shared secret"), KeyID: []byte("device-42")}}
	get := func(ctx context.Context) error {
		cert, key, err := cmp.Enroll(ctx, c, "CN=device.example")
		_, _ = cert, key
		return err
	}
	_ = get // Calling it contacts the server.
	fmt.Println(cmp.GrantedWithModifications)
	// Output: granted-with-modifications
}
