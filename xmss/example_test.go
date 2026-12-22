package xmss_test

import (
	"fmt"

	"recursiveai.org/go/onecrypto/lms"
	"recursiveai.org/go/onecrypto/xmss"
)

func Example() {
	// A memory store suits a key that dies with the process. A key that is
	// kept needs a durable one, such as an lms.FileStore.
	key, err := xmss.GenerateKey(nil, xmss.SHA2_10_256, &lms.MemoryStore{})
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
