package openpgp_test

import (
	"bytes"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"errors"
	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/packet"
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

// ada generates a certificate for the examples.
func ada() *openpgp.Certificate {
	c, err := openpgp.Generate(&openpgp.GenerateOptions{UserIDs: []string{"Ada <ada@example.org>"}})
	if err != nil {
		log.Fatal(err)
	}
	return c
}

func ExampleWKDURLs() {
	_, direct, err := openpgp.WKDURLs("Joe.Doe@Example.ORG")
	fmt.Println(direct, err)
	// Output: https://example.org/.well-known/openpgpkey/hu/iy9q119eutrkn8s1mk4r39qejnbu3n5q?l=Joe.Doe <nil>
}

func ExampleReadLookupResponse() {
	public, err := ada().Public()
	if err != nil {
		log.Fatal(err)
	}
	response, err := public.Armored()
	if err != nil {
		log.Fatal(err)
	}
	ring, err := openpgp.ReadLookupResponse(response, &openpgp.LookupOptions{Address: "ADA@example.org"})
	fmt.Println(len(ring), err)
	// Output: 1 <nil>
}

func ExampleParseAutocryptHeader() {
	field, err := openpgp.AutocryptHeader{Address: "ada@example.org", Certificate: ada(), PreferEncrypt: true}.Format(time.Time{})
	if err != nil {
		log.Fatal(err)
	}
	address, key, mutual, err := openpgp.ParseAutocryptHeader(strings.TrimPrefix(field, "Autocrypt: "))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(address, mutual, key.HasSecret())
	// Output: ada@example.org true false
}

func ExampleAutocryptPeer() {
	field, err := openpgp.AutocryptHeader{Address: "ada@example.org", Certificate: ada(), PreferEncrypt: true}.Format(time.Time{})
	if err != nil {
		log.Fatal(err)
	}
	var peer openpgp.AutocryptPeer
	peer.Update("ada@example.org", openpgp.AutocryptMessage{
		From: []string{"ada@example.org"}, Received: time.Now(),
		Headers: []string{strings.TrimPrefix(field, "Autocrypt: ")},
	})
	advice, _ := peer.Recommend(&openpgp.AutocryptOptions{PreferEncrypt: true})
	fmt.Println(openpgp.CombineRecommendations(advice))
	// Output: encrypt
}

func ExampleCertificate_NewSetupMessage() {
	message, code, err := ada().NewSetupMessage(&openpgp.SetupOptions{PreferEncrypt: true})
	if err != nil {
		log.Fatal(err)
	}
	// The user reads the code off one device and types it on the other.
	key, mutual, err := openpgp.OpenSetupMessage(message, code)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(key.HasSecret(), mutual)
	// Output: true true
}

func ExampleCertificate_Revoke() {
	c := ada()
	if err := c.Revoke(c.Primary, openpgp.RevocationReason{Code: 2, Text: "laptop lost"}, nil); err != nil {
		log.Fatal(err)
	}
	fmt.Println(c.Primary.State(time.Time{}, nil).Revoked)
	// Output: true
}

func ExampleCertificate_AddUserID() {
	c := ada()
	if err := c.AddUserID("Ada <ada@work.example>", nil); err != nil {
		log.Fatal(err)
	}
	if err := c.SetPrimaryUserID("Ada <ada@work.example>", nil); err != nil {
		log.Fatal(err)
	}
	fmt.Println(len(c.UserIDs))
	// Output: 2
}

func ExampleCertificate_Certify() {
	introducer, friend := ada(), ada()
	err := introducer.Certify(friend, "Ada <ada@example.org>", &openpgp.EditOptions{
		Certification: &openpgp.Certification{Type: packet.SigPositiveCertification},
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(len(friend.UserIDs[0].Signatures))
	// Output: 2
}

func ExampleCertificate_ChangePassphrase() {
	c := ada()
	if err := c.ChangePassphrase([]byte("correct horse"), nil); err != nil {
		log.Fatal(err)
	}
	_, err := openpgp.SignBytes(nil, []openpgp.Signer{{Certificate: c}}, nil)
	fmt.Println(errors.Is(err, onecrypto.ErrPassphrase))
	// Output: true
}

func ExampleCertificate_Merge() {
	c := ada()
	published, err := c.Public()
	if err != nil {
		log.Fatal(err)
	}
	if err := c.SetExpiry(c.Primary, time.Now().AddDate(2, 0, 0), nil); err != nil {
		log.Fatal(err)
	}
	if err := published.Merge(c); err != nil {
		log.Fatal(err)
	}
	fmt.Println(published.HasSecret())
	// Output: true
}

// In PGP/MIME the signature is often found in content that an earlier call
// decrypted, so the second call is told whom that content was encrypted to.
func ExampleVerifyOptions_encryptedTo() {
	sender, me := ada(), ada()
	// The signature names me as its recipient.
	msg, err := openpgp.EncryptBytes([]byte("Hello"), openpgp.Keyring{me}, &openpgp.EncryptOptions{
		Signers: []openpgp.Signer{{Certificate: sender}},
	})
	if err != nil {
		log.Fatal(err)
	}
	verify := &openpgp.VerifyOptions{Certificates: openpgp.Keyring{sender}}
	signed, decrypted, err := openpgp.DecryptBytes(msg, openpgp.Keyring{me}, &openpgp.DecryptOptions{Verify: verify})
	if err != nil {
		log.Fatal(err)
	}
	// Verifying a signature found in the plaintext would take this.
	verify.EncryptedTo = decrypted.EncryptedTo
	fmt.Printf("%s %v\n", signed, bytes.Equal(verify.EncryptedTo, me.Fingerprint()))
	// Output: Hello true
}

// A local certification stays with its maker.
func ExampleCertificate_PublicWithLocal() {
	alice, err := openpgp.Generate(&openpgp.GenerateOptions{UserIDs: []string{"Alice <alice@example.org>"}})
	if err != nil {
		panic(err)
	}
	bob, err := openpgp.Generate(&openpgp.GenerateOptions{UserIDs: []string{"Bob <bob@example.org>"}})
	if err != nil {
		panic(err)
	}
	err = alice.Certify(bob, "Bob <bob@example.org>", &openpgp.EditOptions{Certification: &openpgp.Certification{Local: true}})
	if err != nil {
		panic(err)
	}
	shared, err := bob.Public()
	if err != nil {
		panic(err)
	}
	kept, err := bob.PublicWithLocal()
	if err != nil {
		panic(err)
	}
	fmt.Println(len(shared.UserIDs[0].Signatures), len(kept.UserIDs[0].Signatures))
	// Output: 1 2
}
