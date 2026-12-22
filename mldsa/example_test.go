package mldsa_test

import (
	"fmt"

	"recursiveai.org/go/onecrypto/mldsa"
)

func Example() {
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		panic(err)
	}
	opts := &mldsa.Options{Context: "example"}
	sig, err := sk.Sign(nil, []byte("hello"), opts)
	if err != nil {
		panic(err)
	}
	err = mldsa.Verify(sk.PublicKey(), []byte("hello"), sig, opts)
	fmt.Println(len(sig), err)
	// Output: 3309 <nil>
}
