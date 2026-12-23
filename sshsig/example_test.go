package sshsig_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"log"
	"strings"

	"recursiveai.org/go/onecrypto/sshkey"
	"recursiveai.org/go/onecrypto/sshsig"
)

func Example() {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	key, err := sshkey.NewPublicKey(public)
	if err != nil {
		log.Fatal(err)
	}
	signature, err := sshsig.Sign(strings.NewReader("release"), private, "file", nil)
	if err != nil {
		log.Fatal(err)
	}
	line := append([]byte(`alice@example.com namespaces="file" `), key.MarshalAuthorizedKey()...)
	signers, err := sshsig.ParseAllowedSigners(line)
	if err != nil {
		log.Fatal(err)
	}
	result, err := sshsig.Verify(signature, strings.NewReader("release"), "file", "alice@example.com", signers, nil)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("allowed by line", result.Signer.Line)
	// Output: allowed by line 1
}
