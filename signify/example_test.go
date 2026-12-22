package signify_test

import (
	"fmt"
	"log"

	"recursiveai.org/go/onecrypto/signify"
)

func Example() {
	key, err := signify.GenerateKey()
	if err != nil {
		log.Fatal(err)
	}
	signed, err := signify.SignEmbedded([]byte("release"), key, "")
	if err != nil {
		log.Fatal(err)
	}
	message, err := signify.VerifyEmbedded(signed, key.Public())
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s\n", message)
	// Output: release
}
