package ades_test

import (
	"context"
	"crypto/x509"
	"fmt"
	"log"
	"slices"

	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/xmldsig"
)

func ExampleSignXAdES() {
	ca, err := pkix.NewCA("Example Root")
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

	res, err := ades.VerifyXAdES(signed, &ades.VerifyOptions{Roots: []*x509.Certificate{root}, CRLs: []*pkix.CRL{crl}})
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

// Whether the file at hand is what was signed is a question to the references:
// a signature over data of its own passes without asking for the file.
func ExampleVerifyXAdES_externalFile() {
	ca, err := pkix.NewCA("Example Root")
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
	file := []byte("pay 100")
	opts := &ades.VerifyOptions{Roots: []*x509.Certificate{root}, CRLs: []*pkix.CRL{crl},
		Resolver: func(uri string) (xmldsig.External, error) {
			if uri != "order.txt" {
				return xmldsig.External{}, fmt.Errorf("no file %q", uri)
			}
			return xmldsig.External{Data: file}, nil
		}}
	fileSigned := func(document []byte) bool {
		result, err := ades.VerifyXAdES(document, opts)
		if err != nil {
			return false
		}
		for _, s := range result.Signatures {
			if !slices.ContainsFunc(s.Signature.References, func(r *xmldsig.Reference) bool { return r.External && r.URI == "order.txt" }) {
				return false
			}
		}
		return true
	}

	signer := xmldsig.Signer{Key: id.PrivateKey, Certificate: certificate}
	overFile, err := ades.SignXAdES(context.Background(), file, signer, &ades.XAdESOptions{Form: ades.Detached, URI: "order.txt"})
	if err != nil {
		log.Fatal(err)
	}
	overOwnData, err := ades.SignXAdES(context.Background(), []byte("<order>pay 999</order>"), signer, nil)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(fileSigned(overFile), fileSigned(overOwnData))
	// Output: true false
}

func ExampleAugmentXAdES() {
	_, err := ades.AugmentXAdES(context.Background(), []byte(`<invoice/>`), ades.LevelLT, nil)
	fmt.Println(err)
	// Output:
	// ades: the validation data needed for this level is missing
}

func ExamplePrepareXAdES() {
	ca, err := pkix.NewCA("Example Root")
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
