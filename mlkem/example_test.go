package mlkem_test

import (
	"bytes"
	"fmt"

	"recursiveai.org/go/onecrypto/mlkem"
)

func Example() {
	// The recipient makes a key and publishes the encapsulation key.
	dk, err := mlkem.GenerateKey(mlkem.MLKEM768())
	if err != nil {
		panic(err)
	}
	published := dk.EncapsulationKey().Bytes()

	// The sender encapsulates to it.
	ek, err := mlkem.NewEncapsulationKey(mlkem.MLKEM768(), published)
	if err != nil {
		panic(err)
	}
	senderKey, ciphertext := ek.Encapsulate()

	recipientKey, err := dk.Decapsulate(ciphertext)
	if err != nil {
		panic(err)
	}
	fmt.Println(bytes.Equal(senderKey, recipientKey))
	// Output: true
}
