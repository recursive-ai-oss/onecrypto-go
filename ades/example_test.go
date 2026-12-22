package ades_test

import (
	"context"
	"crypto/x509"
	"fmt"
	"log"

	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/xmldsig"
)

func ExampleSignXAdES() {
	ca, err := pkix.CreateCA("Example Root")
	if err != nil {
		log.Fatal(err)
	}
	id, err := ca.IssueSigner("signer@example.org")
	if err != nil {
		log.Fatal(err)
	}
	crl, err := ca.Revoke(0)
	if err != nil {
		log.Fatal(err)
	}
	certificate, err := id.Certificate.X509()
	if err != nil {
		log.Fatal(err)
	}
	root, err := ca.Certificate.X509()
	if err != nil {
		log.Fatal(err)
	}

	signed, err := ades.SignXAdES(context.Background(), []byte(`<invoice><total>100.00</total></invoice>`),
		xmldsig.Signer{Key: id.PrivateKey, Certificate: certificate},
		&ades.XAdESOptions{ClaimedRoles: []string{"Accountant"}})
	if err != nil {
		log.Fatal(err)
	}

	res, err := ades.VerifyXAdES(signed, &ades.VerifyOptions{Roots: []*x509.Certificate{root}, CRLs: [][]byte{crl.Raw}})
	if err != nil {
		log.Fatal(err)
	}
	s := res.Signatures[0]
	fmt.Println(s.Indication, s.Level, s.ClaimedRoles)
	total := res.Document.Root().Children()[0]
	fmt.Println("total signed:", s.Covers(total))
	// Output:
	// TOTAL-PASSED B-B [Accountant]
	// total signed: true
}

func ExampleVerifyXAdES() {
	_, err := ades.VerifyXAdES([]byte(`<invoice/>`), nil)
	fmt.Println(err)
	// Output:
	// ades: the document has no signature, nothing was verified
}

func ExampleAugmentXAdES() {
	_, err := ades.AugmentXAdES(context.Background(), []byte(`<invoice/>`), ades.LevelLT, nil)
	fmt.Println(err)
	// Output:
	// ades: the validation data needed for this level is missing
}

func ExamplePrepareXAdES() {
	ca, err := pkix.CreateCA("Example Root")
	if err != nil {
		log.Fatal(err)
	}
	id, err := ca.IssueSigner("signer@example.org")
	if err != nil {
		log.Fatal(err)
	}
	certificate, err := id.Certificate.X509()
	if err != nil {
		log.Fatal(err)
	}
	// The key stays elsewhere: only the certificate is needed to prepare.
	prepared, err := ades.PrepareXAdES([]byte(`<invoice/>`), xmldsig.Signer{Certificate: certificate}, nil)
	if err != nil {
		log.Fatal(err)
	}
	signed, err := prepared.Sign(id.PrivateKey)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(len(signed.Signatures()))
	// Output:
	// 1
}
