package minisign_test

import (
	"fmt"
	"log"
	"strings"

	"recursiveai.org/go/onecrypto/minisign"
)

func Example() {
	key, err := minisign.GenerateKey()
	if err != nil {
		log.Fatal(err)
	}
	sig, err := minisign.Sign(strings.NewReader("release"), key, &minisign.SignOptions{TrustedComment: "version 1"})
	if err != nil {
		log.Fatal(err)
	}
	v, err := minisign.Verify(strings.NewReader("release"), sig, key.Public(), nil)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(v.TrustedComment)
	// Output: version 1
}
