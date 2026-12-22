package est_test

import (
	"context"
	"fmt"

	"recursiveai.org/go/onecrypto/online/est"
)

func ExampleEnroll() {
	c := &est.Client{URL: "https://ca.example/.well-known/est", Authorization: "Basic ZGV2aWNlOnNlY3JldA=="}
	get := func(ctx context.Context) error {
		cert, key, err := est.Enroll(ctx, c, "device.example")
		_, _ = cert, key
		return err
	}
	_ = get // Calling it contacts the server.
	fmt.Println(c.URL)
	// Output: https://ca.example/.well-known/est
}
