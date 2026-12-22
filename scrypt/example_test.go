package scrypt_test

import (
	"fmt"

	"recursiveai.org/go/onecrypto/scrypt"
)

func Example() {
	// The second test vector of RFC 7914; new data needs a random salt.
	key, err := scrypt.Key([]byte("password"), []byte("NaCl"), scrypt.Params{N: 1024, R: 8, P: 16}, 16)
	if err != nil {
		panic(err)
	}
	fmt.Printf("%x\n", key)
	// Output: fdbabe1c9d3472007856e7190d01e9fe
}
