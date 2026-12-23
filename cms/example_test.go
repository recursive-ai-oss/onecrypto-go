package cms_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"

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
	// These certificates come with no revocation data, so unknown is accepted.
	return &cms.VerifyOptions{Roots: []*x509.Certificate{root}, AllowUnknownRevocation: true}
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

// exampleSigner makes a key and a self-signed certificate for it. Real signers
// have a certificate from an authority and often a key in a token or service.
func exampleSigner() cms.Signer {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Alice"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	certificate, err := x509.ParseCertificate(raw)
	if err != nil {
		panic(err)
	}
	return cms.Signer{Certificate: certificate, Key: key}
}

func ExampleSign() {
	signer := exampleSigner()
	content := "Content-Type: text/plain\r\n\r\nHello.\r\n"

	// The detached signature of a multipart/signed message.
	micalg, err := cms.MICAlg(signer)
	if err != nil {
		fmt.Println(err)
		return
	}
	var signature bytes.Buffer
	err = cms.Sign(&signature, strings.NewReader(content), []cms.Signer{signer}, &cms.SignOptions{Detached: true})
	if err != nil {
		fmt.Println(err)
		return
	}
	res, err := cms.VerifyDetached(&signature, strings.NewReader(content), &cms.VerifyOptions{SignatureOnly: true})
	fmt.Println(micalg, err, res.Signers[0].Certificate.Subject.CommonName)
	// Output: sha-256 <nil> Alice
}

func ExampleSignBytes() {
	msg, err := cms.SignBytes([]byte("Hello."), []cms.Signer{exampleSigner()}, nil)
	if err != nil {
		fmt.Println(err)
		return
	}
	content, _, err := cms.VerifyBytes(msg, &cms.VerifyOptions{SignatureOnly: true})
	fmt.Println(string(content), err)
	// Output: Hello. <nil>
}

func ExamplePrepare() {
	signer := exampleSigner()
	key := signer.Key
	signer.Key = nil

	p, err := cms.Prepare(strings.NewReader("Hello."), []cms.Signer{signer}, &cms.SignOptions{Detached: true})
	if err != nil {
		fmt.Println(err)
		return
	}
	// The state can be stored, and the digest sent to whoever holds the key.
	state, err := p.MarshalBinary()
	if err != nil {
		fmt.Println(err)
		return
	}
	tbs := p.ToBeSigned()[0]
	signature, err := key.Sign(rand.Reader, tbs.Digest, tbs.Hash)
	if err != nil {
		fmt.Println(err)
		return
	}

	var restored cms.Prepared
	if err := restored.UnmarshalBinary(state); err != nil {
		fmt.Println(err)
		return
	}
	var msg bytes.Buffer
	if err := restored.Complete(&msg, nil, [][]byte{signature}); err != nil {
		fmt.Println(err)
		return
	}
	_, err = cms.VerifyDetached(&msg, strings.NewReader("Hello."), &cms.VerifyOptions{SignatureOnly: true})
	fmt.Println(err)
	// Output: <nil>
}

func ExampleCountersign() {
	msg, err := cms.SignBytes([]byte("Hello."), []cms.Signer{exampleSigner()}, nil)
	if err != nil {
		fmt.Println(err)
		return
	}
	msg, err = cms.Countersign(msg, 0, exampleSigner(), nil)
	if err != nil {
		fmt.Println(err)
		return
	}
	_, res, err := cms.VerifyBytes(msg, &cms.VerifyOptions{SignatureOnly: true})
	if err != nil {
		fmt.Println(err)
		return
	}
	// The error of verification does not speak for countersignatures.
	fmt.Println(res.Signers[0].Countersignatures[0].SignatureValid)
	// Output: true
}
