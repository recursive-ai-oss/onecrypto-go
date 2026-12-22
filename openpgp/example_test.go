package openpgp_test

import (
	"bytes"
	"fmt"
	"log"
	"os"
	"strings"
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

func ExampleEncrypt() {
	keys := certificates("a4-v6-secret.asc")
	message, err := openpgp.EncryptBytes([]byte("meet at noon"), keys, &openpgp.EncryptOptions{Armor: true})
	if err != nil {
		log.Fatal(err)
	}
	content, result, err := openpgp.DecryptBytes(message, keys, nil)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s (%s)\n", content, result.Protection)
	// Output: meet at noon (aead)
}

func ExampleSign() {
	keys := certificates("a4-v6-secret.asc")
	signed, err := openpgp.SignBytes([]byte("I agree"), []openpgp.Signer{{Certificate: keys[0]}}, nil)
	if err != nil {
		log.Fatal(err)
	}
	content, _, err := openpgp.VerifyBytes(signed, &openpgp.VerifyOptions{Certificates: keys})
	fmt.Printf("%s %v\n", content, err)
	// Output: I agree <nil>
}

func ExampleSignDetached() {
	keys := certificates("a4-v6-secret.asc")
	var signature bytes.Buffer
	err := openpgp.SignDetached(&signature, strings.NewReader("release 1.0"), []openpgp.Signer{{Certificate: keys[0]}}, nil)
	if err != nil {
		log.Fatal(err)
	}
	_, err = openpgp.VerifyDetached(&signature, strings.NewReader("release 1.0"), &openpgp.VerifyOptions{Certificates: keys})
	fmt.Println(err)
	// Output: <nil>
}

func ExampleSignCleartext() {
	keys := certificates("a4-v6-secret.asc")
	var message, text bytes.Buffer
	err := openpgp.SignCleartext(&message, strings.NewReader("- one\n- two\n"), []openpgp.Signer{{Certificate: keys[0]}}, nil)
	if err != nil {
		log.Fatal(err)
	}
	if _, err := openpgp.VerifyCleartext(&text, &message, &openpgp.VerifyOptions{Certificates: keys}); err != nil {
		log.Fatal(err)
	}
	fmt.Println(text.String())
	// Output:
	// - one
	// - two
}

func ExamplePrepareDetached() {
	keys := certificates("a4-v6-secret.asc")
	prepared, err := openpgp.PrepareDetached(strings.NewReader("release 1.0"), []openpgp.Signer{{Certificate: keys[0]}}, nil)
	if err != nil {
		log.Fatal(err)
	}
	// The state goes wherever the signature is completed.
	state, err := prepared.MarshalBinary()
	if err != nil {
		log.Fatal(err)
	}
	var restored openpgp.Prepared
	if err := restored.UnmarshalBinary(state); err != nil {
		log.Fatal(err)
	}
	for _, t := range restored.ToBeSigned() {
		// An Ed25519 key signs t.Digest as its message.
		fmt.Println(t.Hash, len(t.Digest))
	}
	// Output: SHA-256 32
}

func ExampleGenerate() {
	c, err := openpgp.Generate(&openpgp.GenerateOptions{UserIDs: []string{"Ada <ada@example.org>"}, Version: 6})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(c.UserIDs[0].Email(), c.Primary.Version(), len(c.Subkeys), c.HasSecret())
	// Output: ada@example.org 6 1 true
}
