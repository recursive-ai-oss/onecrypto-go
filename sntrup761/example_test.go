package sntrup761_test

import (
	"bytes"
	"fmt"

	"recursiveai.org/go/onecrypto/sntrup761"
)

func Example() {
	dk, err := sntrup761.GenerateKey()
	if err != nil {
		panic(err)
	}
	// The holder of dk publishes its public key; the peer encapsulates to it.
	ek, err := sntrup761.NewEncapsulationKey(dk.EncapsulationKey().Bytes())
	if err != nil {
		panic(err)
	}
	sent, ciphertext := ek.Encapsulate()
	received, err := dk.Decapsulate(ciphertext)
	if err != nil {
		panic(err)
	}
	fmt.Println(len(ciphertext), bytes.Equal(sent, received))
	// Output: 1039 true
}
