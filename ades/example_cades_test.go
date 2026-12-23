package ades_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"log"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/xmldsig"
)

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

// exampleSetup makes a signer, the options that trust it, and a time-stamping
// authority in this process. Real signatures name an outside authority.
func exampleSetup() (cms.Signer, *ades.VerifyOptions, ades.Timestamper) {
	ca, err := pkix.CreateCA("Example Root")
	check(err)
	id, err := ca.IssueSigner("signer@example.org")
	check(err)
	tsa, err := ca.IssueTimeStamping("Example TSA")
	check(err)
	crl, err := ca.Revoke(0)
	check(err)
	root, err := ca.Certificate.X509()
	check(err)
	certificate, err := id.Certificate.X509()
	check(err)
	authority, err := tsa.Certificate.X509()
	check(err)
	stamper := ades.TimestamperFunc(func(_ context.Context, _ crypto.Hash, digest []byte) ([]byte, error) {
		var b der.Builder
		b.Sequence(func(b *der.Builder) {
			b.Int64(1)
			b.OID(asn1.ObjectIdentifier{1, 2, 3, 4})
			b.Sequence(func(b *der.Builder) {
				b.Sequence(func(b *der.Builder) { b.OID(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}) })
				b.OctetString(digest)
			})
			b.Int64(1)
			b.Primitive(der.ClassUniversal, der.TagGeneralizedTime, []byte(time.Now().UTC().Format("20060102150405Z")))
		})
		info, err := b.Bytes()
		if err != nil {
			return nil, err
		}
		return cms.SignBytes(info, []cms.Signer{{Key: tsa.PrivateKey, Certificate: authority}},
			&cms.SignOptions{ContentType: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}})
	})
	verify := &ades.VerifyOptions{Roots: []*x509.Certificate{root}, CRLs: [][]byte{crl.Raw}}
	return cms.Signer{Key: id.PrivateKey, Certificate: certificate}, verify, stamper
}

func ExampleSignCAdES() {
	signer, trust, tsa := exampleSetup()
	message, err := ades.SignCAdES(context.Background(), []byte("an invoice"), signer,
		&ades.CAdESOptions{Level: ades.LevelLT, Timestamper: tsa, Validation: trust})
	check(err)
	res, err := ades.VerifyCAdES(message, nil, trust)
	check(err)
	fmt.Printf("%s %v %s\n", res.Content, res.Signatures[0].Indication, res.Signatures[0].Level)
	// Output:
	// an invoice TOTAL-PASSED B-LT
}

func ExampleVerifyCAdES() {
	signer, trust, _ := exampleSetup()
	message, err := ades.SignCAdES(context.Background(), []byte("an invoice"), signer, &ades.CAdESOptions{Detached: true})
	check(err)
	_, err = ades.VerifyCAdES(message, strings.NewReader("another invoice"), trust)
	fmt.Println(err != nil)
	// Output:
	// true
}

func ExampleAugmentCAdES() {
	signer, trust, tsa := exampleSetup()
	message, err := ades.SignCAdES(context.Background(), []byte("an invoice"), signer, nil)
	check(err)
	message, err = ades.AugmentCAdES(context.Background(), message, ades.LevelLTA,
		&ades.AugmentOptions{Timestamper: tsa, Validation: *trust})
	check(err)
	res, err := ades.VerifyCAdES(message, nil, trust)
	check(err)
	fmt.Println(res.Signatures[0].Level)
	// Output:
	// B-LTA
}

func ExamplePrepareCAdES() {
	signer, trust, _ := exampleSetup()
	key := signer.Key
	signer.Key = nil // the key stays elsewhere
	prepared, err := ades.PrepareCAdES(strings.NewReader("an invoice"), signer, nil)
	check(err)
	tbs := prepared.ToBeSigned()[0]
	signature, err := key.Sign(rand.Reader, tbs.Digest, tbs.Hash)
	check(err)
	message, err := prepared.CompleteBytes([]byte("an invoice"), [][]byte{signature})
	check(err)
	_, err = ades.VerifyCAdES(message, nil, trust)
	fmt.Println(err)
	// Output:
	// <nil>
}

func ExampleCAdESResult_Report() {
	signer, trust, _ := exampleSetup()
	message, err := ades.SignCAdES(context.Background(), []byte("an invoice"), signer, nil)
	check(err)
	res, err := ades.VerifyCAdES(message, nil, trust)
	check(err)
	report, err := res.Report()
	check(err)
	fmt.Println(bytes.Contains(report, []byte("total-passed")))
	// Output:
	// true
}

// A PDF library gives the octets the ByteRange selects and stores Contents.
func ExampleSignPAdES() {
	signer, trust, _ := exampleSetup()
	signed := []byte("the octets the ByteRange selects")
	contents, err := ades.SignPAdES(context.Background(), bytes.NewReader(signed), signer, nil)
	check(err)
	res, err := ades.VerifyPAdES([]ades.PDFSignature{{
		SubFilter: ades.SubFilterCAdES, Contents: contents, SignedContent: bytes.NewReader(signed),
		RevisionEnd: 1000, SigningTime: time.Now(),
	}}, ades.PDFStore{}, trust)
	check(err)
	fmt.Println(res.Signatures[0].Level)
	// Output:
	// B-B
}

func ExamplePreparePAdES() {
	signer, _, _ := exampleSetup()
	signer.Key = nil
	prepared, err := ades.PreparePAdES(strings.NewReader("the octets the ByteRange selects"), signer, nil)
	check(err)
	fmt.Println(len(prepared.ToBeSigned()))
	// Output:
	// 1
}

func ExampleTimestampPAdES() {
	signer, trust, tsa := exampleSetup()
	signed := []byte("the octets the ByteRange selects")
	contents, err := ades.SignPAdES(context.Background(), bytes.NewReader(signed), signer, nil)
	check(err)
	contents, err = ades.TimestampPAdES(context.Background(), contents, &ades.CAdESOptions{Timestamper: tsa, Validation: trust})
	check(err)
	res, err := ades.VerifyPAdES([]ades.PDFSignature{{
		SubFilter: ades.SubFilterCAdES, Contents: contents, SignedContent: bytes.NewReader(signed),
		RevisionEnd: 1000, SigningTime: time.Now(),
	}}, ades.PDFStore{}, trust)
	check(err)
	fmt.Println(res.Signatures[0].Level)
	// Output:
	// B-T
}

func ExamplePAdESResult_ValidationData() {
	signer, trust, tsa := exampleSetup()
	signed := []byte("the octets the ByteRange selects")
	contents, err := ades.SignPAdES(context.Background(), bytes.NewReader(signed), signer,
		&ades.CAdESOptions{Level: ades.LevelT, Timestamper: tsa})
	check(err)
	res, err := ades.VerifyPAdES([]ades.PDFSignature{{
		SubFilter: ades.SubFilterCAdES, Contents: contents, SignedContent: bytes.NewReader(signed),
		RevisionEnd: 1000, SigningTime: time.Now(),
	}}, ades.PDFStore{}, trust)
	check(err)
	// What to put in the document security store.
	store, err := res.ValidationData()
	check(err)
	fmt.Println(len(store.Certificates) > 0, len(store.CRLs) > 0)
	report, err := res.Report()
	check(err)
	fmt.Println(len(report) > 0)
	// Output:
	// true true
	// true
}

func ExampleNewASiC() {
	signer, trust, tsa := exampleSetup()
	container, err := ades.NewASiC(0, []ades.ASiCFile{
		{Name: "invoice.txt", Data: []byte("an invoice")}, {Name: "terms.txt", Data: []byte("the terms")},
	})
	check(err)
	check(container.SignCAdES(context.Background(), nil, signer, nil))
	check(container.Timestamp(context.Background(), nil, &ades.AugmentOptions{Timestamper: tsa}))
	check(container.Archive(context.Background(), &ades.AugmentOptions{Timestamper: tsa, Validation: *trust}))
	data, err := container.Bytes()
	check(err)

	res, err := ades.VerifyASiC(data, trust)
	check(err)
	fmt.Println(res.Type, res.Indication, res.Signatures[0].Covered)
	// Output:
	// ASiC-E TOTAL-PASSED [invoice.txt terms.txt]
}

func ExampleReadASiC() {
	container, err := ades.NewASiC(0, []ades.ASiCFile{{Name: "invoice.txt", Data: []byte("an invoice")}})
	check(err)
	data, err := container.Bytes()
	check(err)
	read, err := ades.ReadASiC(data, ades.ASiCLimits{})
	check(err)
	// Reading verifies nothing: see VerifyASiC.
	content, _ := read.File("invoice.txt")
	fmt.Printf("%s %d %d %s\n", read.Type, len(read.DataFiles()), len(read.Evidence()), content)
	// Output:
	// ASiC-S 1 0 an invoice
}

func ExampleVerifyASiC() {
	_, err := ades.VerifyASiC([]byte("not a container"), nil)
	fmt.Println(err != nil)
	// Output:
	// true
}

func ExampleASiC_SignXAdES() {
	signer, trust, _ := exampleSetup()
	container, err := ades.NewASiC(0, []ades.ASiCFile{{Name: "invoice.txt", Data: []byte("an invoice")}})
	check(err)
	check(container.SignXAdES(context.Background(), nil, xmldsig.Signer{Key: signer.Key, Certificate: signer.Certificate}, nil))
	data, err := container.Bytes()
	check(err)
	res, err := ades.VerifyASiC(data, trust)
	check(err)
	fmt.Println(res.Indication, res.Signatures[0].Kind)
	// Output:
	// TOTAL-PASSED xades
}

func ExampleASiC_Augment() {
	signer, trust, tsa := exampleSetup()
	container, err := ades.NewASiC(0, []ades.ASiCFile{{Name: "invoice.txt", Data: []byte("an invoice")}})
	check(err)
	check(container.SignCAdES(context.Background(), nil, signer, nil))
	check(container.Augment(context.Background(), ades.LevelLT, &ades.AugmentOptions{Timestamper: tsa, Validation: *trust}))
	data, err := container.Bytes()
	check(err)
	res, err := ades.VerifyASiC(data, trust)
	check(err)
	fmt.Println(res.Signatures[0].Level)
	// Output:
	// B-LT
}

func ExampleNewASiCManifest() {
	files := []ades.ASiCFile{{Name: "invoice.txt", Data: []byte("an invoice")}}
	manifest, err := ades.NewASiCManifest("META-INF/signature001.p7s", "application/pkcs7-signature", files, 0, "")
	check(err)
	m, err := ades.ParseASiCManifest(manifest, xmldsig.Limits{})
	check(err)
	fmt.Println(m.Signature, m.Objects[0].Name)
	// Output:
	// META-INF/signature001.p7s invoice.txt
}
