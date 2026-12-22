package slhdsa_test

import (
	"fmt"

	"recursiveai.org/go/onecrypto/slhdsa"
)

func Example() {
	key, err := slhdsa.GenerateKey(nil, slhdsa.SHA2_128f)
	if err != nil {
		panic(err)
	}
	options := &slhdsa.Options{Context: "example"}
	signature, err := key.Sign(nil, []byte("hello"), options)
	if err != nil {
		panic(err)
	}
	err = slhdsa.Verify(key.PublicKey(), []byte("hello"), signature, options)
	fmt.Println(key.ParameterSet(), len(signature), err)
	// Output: SLH-DSA-SHA2-128f 17088 <nil>
}
