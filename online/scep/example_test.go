package scep_test

import (
	"context"
	"encoding/hex"
	"fmt"

	"recursiveai.org/go/onecrypto/online/scep"
)

func ExampleEnroll() {
	// The fingerprint of the authority's certificate, from its operator.
	fingerprint, _ := hex.DecodeString("2b2aadb340e009256e2abb0a652348b1de191b0a72e92caf5d4985e3328394c2")
	c := &scep.Client{URL: "http://ca.example/scep", Fingerprint: fingerprint}
	get := func(ctx context.Context) error {
		cert, key, err := scep.Enroll(ctx, c, "CN=device.example", "one-time password")
		_, _ = cert, key
		return err
	}
	_ = get // Calling it contacts the server.
	fmt.Println(scep.Pending)
	// Output: pending
}
