package pkix_test

import (
	"crypto/ed25519"
	"fmt"

	"recursiveai.org/go/onecrypto/pkix"
)

func ExamplePublicKeyInfo_PSSRestriction() {
	info, err := pkix.NewPublicKeyInfo(ed25519.PublicKey(make([]byte, ed25519.PublicKeySize)))
	if err != nil {
		panic(err)
	}
	// Only an RSASSA-PSS key with parameters restricts its signatures.
	_, _, _, restricted, err := info.PSSRestriction()
	fmt.Println(restricted, err)
	// Output: false <nil>
}
