package pkix_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/asn1"
	"fmt"
	"time"

	"recursiveai.org/go/onecrypto/policy"

	"recursiveai.org/go/onecrypto/pkix"
)

func ExampleParseNameString() {
	name, err := pkix.ParseNameString("CN=Jane Doe,O=Example,C=CH")
	if err != nil {
		panic(err)
	}
	// The encoding has the most significant part first.
	first, _ := name.RDNs[0][0].Text()
	fmt.Println(first, name)
	// Output: CH CN=Jane Doe,O=Example,C=CH
}

// Signing in two steps, for a key that is somewhere else.
func ExamplePrepared() {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	key, err := pkix.NewPublicKeyInfo(public)
	if err != nil {
		panic(err)
	}
	prepared, err := pkix.PrepareRequest(&pkix.RequestTemplate{}, key, nil)
	if err != nil {
		panic(err)
	}
	state, err := prepared.MarshalBinary()
	if err != nil {
		panic(err)
	}

	// Later, and where the key is.
	restored, err := pkix.ParsePrepared(state)
	if err != nil {
		panic(err)
	}
	signature, err := private.Sign(rand.Reader, restored.ToSign(), restored.SignerOpts())
	if err != nil {
		panic(err)
	}
	request, err := restored.CompleteRequest(signature)
	fmt.Println(request.PublicKey.KeyType(), err)
	// Output: ed25519 <nil>
}

func ExampleCreateAttributeCertificate() {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	name, _ := pkix.ParseNameString("CN=Attribute Authority")
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	authority, err := pkix.CreateRoot(name, key, now, 365, nil)
	if err != nil {
		panic(err)
	}
	a, err := pkix.CreateAttributeCertificate(&pkix.AttributeCertificateTemplate{
		Holder:    pkix.Holder{EntityName: pkix.NamesOf("jane@example.org")},
		NotBefore: now, NotAfter: now.Add(time.Hour),
		// id-at-role with an empty value.
		Attributes: []pkix.Attribute{{Type: []int{2, 5, 4, 72}, Values: [][]byte{{0x30, 0}}}},
	}, authority, key, nil)
	if err != nil {
		panic(err)
	}
	fmt.Println(a.Holder.EntityName[0].Text, a.Attributes[0].Type)
	// Output: jane@example.org 2.5.4.72
}

func ExampleCheckSignatureAlgorithm() {
	key, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		fmt.Println(err)
		return
	}
	alg := pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 3, 101, 112}}
	d, err := pkix.CheckSignatureAlgorithm(policy.CNSA2(), alg, key, policy.UseVerify, time.Time{})
	fmt.Println(d.Verdict, err)
	// Output: flagged <nil>
}
