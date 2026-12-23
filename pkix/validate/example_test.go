package validate_test

import (
	"context"
	"fmt"
	"log"
	"time"

	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
)

func ExampleValidate() {
	ca, err := pkix.CreateCA("Example Root")
	if err != nil {
		log.Fatal(err)
	}
	server, err := ca.IssueTLSServer("www.example.com")
	if err != nil {
		log.Fatal(err)
	}
	crl, err := ca.Revoke(pkix.ReasonUnspecified)
	if err != nil {
		log.Fatal(err)
	}
	report, err := validate.Validate(server.Certificate, &validate.Options{
		Anchors:    validate.Anchors(ca.Certificate),
		CRLs:       []*pkix.CRL{crl},
		ServerName: "www.example.com",
	})
	fmt.Println(report.Verdict, report.Revocation, err)
	// Output: valid good <nil>
}

// authorities stands for a source that fetches what certificates point to.
type authorities struct {
	known []*pkix.Certificate
	crls  []*pkix.CRL
}

func (a authorities) Issuers(context.Context, *pkix.Certificate) ([]*pkix.Certificate, error) {
	return a.known, nil
}

func (a authorities) Revocation(context.Context, *pkix.Certificate, *pkix.Certificate) ([]*pkix.CRL, []*pkix.OCSPBasicResponse, error) {
	return a.crls, nil, nil
}

func ExampleValidateContext() {
	ca, err := pkix.CreateCA("Example Root")
	if err != nil {
		log.Fatal(err)
	}
	leaf, err := ca.IssueTLSServer("www.example.com")
	if err != nil {
		log.Fatal(err)
	}
	crl, err := ca.Revoke(pkix.ReasonUnspecified)
	if err != nil {
		log.Fatal(err)
	}
	o := &validate.Options{Anchors: validate.Anchors(ca.Certificate), Time: time.Now()}
	// The source is asked for the revocation data the options lack.
	report, err := validate.ValidateContext(context.Background(), leaf.Certificate, o, authorities{crls: []*pkix.CRL{crl}})
	fmt.Println(report.Verdict, err)
	// Output: valid <nil>
}

func ExampleCheckOCSP() {
	r, err := validate.CheckOCSP(nil, nil, nil, nil)
	fmt.Println(r.Status, err != nil)
	// Output: unknown true
}
