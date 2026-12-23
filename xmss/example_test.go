package xmss_test

import (
	"fmt"

	"recursiveai.org/go/onecrypto/lms"
	"recursiveai.org/go/onecrypto/xmss"
)

func Example() {
	// A memory store suits a key that dies with the process. A key that is
	// kept needs a durable one, such as an lms.FileStore.
	key, err := xmss.GenerateKey(nil, xmss.SHA2_10_256, &lms.VolatileStore{})
	if err != nil {
		panic(err)
	}
	signature, err := key.Sign(nil, []byte("release"), nil)
	if err != nil {
		panic(err)
	}
	fmt.Println(xmss.Verify(key.PublicKey(), []byte("release"), signature), len(signature))
	// Output: <nil> 2500
}

// XMSS^MT stacks trees: a height of 20 in four layers gives about a million
// signatures.
func Example_multiTree() {
	key, err := xmss.GenerateMTKey(nil, xmss.MT_SHA2_20_4_256, &lms.VolatileStore{})
	if err != nil {
		panic(err)
	}
	signature, err := key.Sign(nil, []byte("release"), nil)
	if err != nil {
		panic(err)
	}
	fmt.Println(xmss.VerifyMT(key.PublicKey(), []byte("release"), signature))
	// Output: <nil>
}
