package openpgp_test

import (
	"bytes"
	"fmt"
	"os"
	"time"

	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/policy"
)

func load(name string) []byte {
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		panic(err)
	}
	return b
}

func certificates(name string) openpgp.Keyring {
	r, err := openpgp.ParseCertificates(load(name), policy.Limits{})
	if err != nil {
		panic(err)
	}
	return r
}

func ExampleReadCertificates() {
	ring, err := openpgp.ReadCertificates(bytes.NewReader(load("a3-v6-cert.asc")), policy.Limits{})
	if err != nil {
		fmt.Println(err)
		return
	}
	k := ring[0].Primary
	fmt.Printf("version %d %X...\n", k.Version(), k.Fingerprint()[:4])
	fmt.Println(k.State(time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), nil).Valid)
	// Output:
	// version 6 CB186C4F...
	// true
}

func ExampleVerifyDetached() {
	result, err := openpgp.VerifyDetached(
		bytes.NewReader(load("gpg-ed25519.binary.sig")),
		bytes.NewReader(load("binary")),
		&openpgp.VerifyOptions{Certificates: certificates("gpg-ed25519.pub.asc")})
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(result.Signatures[0].Status)
	// Output: valid
}

func ExampleVerify() {
	var content bytes.Buffer
	_, err := openpgp.Verify(&content, bytes.NewReader(load("a7-inline.asc")),
		&openpgp.VerifyOptions{Certificates: certificates("a3-v6-cert.asc")})
	if err != nil {
		// What was written is not authentic.
		content.Reset()
	}
	fmt.Println(err, content.Len() > 0)
	// Output: <nil> true
}

func ExampleVerifyCleartext() {
	var text bytes.Buffer
	_, err := openpgp.VerifyCleartext(&text, bytes.NewReader(load("a6-cleartext.asc")),
		&openpgp.VerifyOptions{Certificates: certificates("a3-v6-cert.asc")})
	fmt.Println(err)
	fmt.Print(text.String())
	// Output:
	// <nil>
	// What we need from the grocery store:
	//
	// - tofu
	// - vegetables
	// - noodles
}

func ExampleMICAlg() {
	signer := openpgp.Signer{Certificate: certificates("gpg-nistp384.pub.asc")[0]}
	alg, err := openpgp.MICAlg(nil, signer)
	fmt.Println(alg, err)
	// Output: pgp-sha384 <nil>
}
