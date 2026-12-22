package cms_test

import (
	"bytes"
	"crypto/x509"
	"fmt"
	"os"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/policy"
)

func load(name string) []byte {
	b, err := os.ReadFile("testdata/openssl/" + name)
	if err != nil {
		panic(err)
	}
	return b
}

func trusted() *cms.VerifyOptions {
	root, err := x509.ParseCertificate(load("root.cer"))
	if err != nil {
		panic(err)
	}
	return &cms.VerifyOptions{Roots: []*x509.Certificate{root}}
}

func ExampleVerify() {
	var content bytes.Buffer
	res, err := cms.Verify(&content, bytes.NewReader(load("rsa-sha256.der")), trusted())
	if err != nil {
		// content must be discarded.
		fmt.Println(err)
		return
	}
	for _, s := range res.Signers {
		fmt.Println(s.Certificate.Subject.CommonName, s.DigestAlgorithm, s.Chain, s.Revocation)
	}
	// Output: rsa SHA-256 trusted unknown
}

func ExampleVerifyDetached() {
	signature := bytes.NewReader(load("p256-detached.der"))
	content := bytes.NewReader(load("content.txt"))
	res, err := cms.VerifyDetached(signature, content, trusted())
	fmt.Println(err, res.Signers[0].Trusted())
	// Output: <nil> true
}

func ExampleVerifyBytes() {
	// Without trust anchors only the signature can be judged, and that has to
	// be asked for.
	_, _, err := cms.VerifyBytes(load("ed25519.der"), nil)
	fmt.Println(err != nil)
	content, res, err := cms.VerifyBytes(load("ed25519.der"), &cms.VerifyOptions{SignatureOnly: true})
	fmt.Println(err, len(content) > 0, res.Signers[0].SignatureValid, res.Signers[0].Chain)
	// Output:
	// true
	// <nil> true true not checked
}

func ExampleCertificatesOnly() {
	c, err := x509.ParseCertificate(load("rsa.cer"))
	if err != nil {
		fmt.Println(err)
		return
	}
	msg, err := cms.CertificatesOnly([]*x509.Certificate{c}, nil)
	if err != nil {
		fmt.Println(err)
		return
	}
	sd, err := cms.ParseSignedData(msg, policy.Limits{})
	fmt.Println(err, len(sd.Certificates), len(sd.Signers), sd.Certificates[0].Subject)
	// Output: <nil> 1 0 CN=rsa,O=Example
}

func ExampleMICAlg() {
	c, err := x509.ParseCertificate(load("p256.cer"))
	if err != nil {
		fmt.Println(err)
		return
	}
	// The value of the micalg parameter, known before anything is signed.
	alg, err := cms.MICAlg(cms.Signer{Certificate: c})
	fmt.Println(alg, err)
	// Output: sha-256 <nil>
}
