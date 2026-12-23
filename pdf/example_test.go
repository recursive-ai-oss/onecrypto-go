package pdf_test

import (
	"context"
	"crypto/rand"
	"fmt"
	"log"

	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/pdf"
	"recursiveai.org/go/onecrypto/policy"
)

// example returns a signer with its trust anchor, a revocation list and a
// time-stamping authority, all made for the occasion, and a PDF file.
func example() (party, []byte) {
	return newParty(exit{}), plain()
}

// exit ends an example that cannot be set up.
type exit struct{}

func (exit) Helper()           {}
func (exit) Fatal(args ...any) { log.Fatal(args...) }

func ExampleSign() {
	p, file := example()
	opts := &pdf.SignOptions{Reason: "Approved"}
	opts.Level = ades.LevelLTA
	opts.Timestamper = p.stamps // a time-stamping authority
	opts.Validation = &p.trust  // trust anchors and revocation data
	signed, err := pdf.Sign(context.Background(), file, p.signer, opts)
	if err != nil {
		log.Fatal(err)
	}
	result, err := pdf.Verify(context.Background(), signed, &pdf.VerifyOptions{VerifyOptions: p.trust})
	if err != nil {
		log.Fatal(err)
	}
	for _, s := range result.Signatures {
		fmt.Println(s.Field, s.Indication, s.DocumentTimestamp)
	}
	// Output:
	// Signature1 TOTAL-PASSED false
	// Timestamp1 TOTAL-PASSED true
}

func ExampleVerify() {
	p, file := example()
	signed, err := pdf.Sign(context.Background(), file, p.signer, nil)
	if err != nil {
		log.Fatal(err)
	}
	// Data added after signing is always reported.
	result, err := pdf.Verify(context.Background(), update(signed, "", map[int]string{4: stream("", "BT ET")}), &pdf.VerifyOptions{VerifyOptions: p.trust})
	s := result.Signatures[0]
	fmt.Println(s.Valid(), s.LaterRevisions, s.Changes[0].Kind, s.Changes[0].Allowed)
	fmt.Println(err != nil)
	// Output:
	// false true content false
	// true
}

func ExampleAugment() {
	p, file := example()
	signed, err := pdf.Sign(context.Background(), file, p.signer, nil)
	if err != nil {
		log.Fatal(err)
	}
	longer, err := pdf.Augment(context.Background(), signed, ades.LevelLT, &pdf.AugmentOptions{Timestamper: p.stamps, Validation: p.trust})
	if err != nil {
		log.Fatal(err)
	}
	result, err := pdf.Verify(context.Background(), longer, &pdf.VerifyOptions{VerifyOptions: p.trust})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(result.Signatures[0].Level, result.Store.Present)
	// Output:
	// B-LT true
}

func ExamplePrepare() {
	p, file := example()
	// Only the certificate is needed to prepare.
	signer := p.signer
	signer.Key = nil
	prepared, err := pdf.Prepare(context.Background(), file, signer, nil)
	if err != nil {
		log.Fatal(err)
	}
	// The file and the state are kept apart until the signature is there.
	kept := prepared.File()
	state, err := prepared.MarshalBinary()
	if err != nil {
		log.Fatal(err)
	}
	later, err := pdf.ParsePrepared(state, policy.Limits{})
	if err != nil {
		log.Fatal(err)
	}
	// Elsewhere, the key signs.
	tbs := later.ToBeSigned()
	value, err := p.signer.Key.Sign(rand.Reader, tbs.Digest, tbs.Hash)
	if err != nil {
		log.Fatal(err)
	}
	signed, err := later.Complete(kept, value)
	if err != nil {
		log.Fatal(err)
	}
	_, err = pdf.Verify(context.Background(), signed, &pdf.VerifyOptions{VerifyOptions: p.trust})
	fmt.Println(err)
	// Output:
	// <nil>
}

func ExampleSignatureFields() {
	p, file := example()
	signed, err := pdf.Sign(context.Background(), file, p.signer, &pdf.SignOptions{Field: "Approval"})
	if err != nil {
		log.Fatal(err)
	}
	fields, err := pdf.SignatureFields(context.Background(), signed, nil)
	if err != nil {
		log.Fatal(err)
	}
	for _, f := range fields {
		fmt.Println(f.Name, f.SubFilter, f.Err)
	}
	// Output:
	// Approval ETSI.CAdES.detached <nil>
}
