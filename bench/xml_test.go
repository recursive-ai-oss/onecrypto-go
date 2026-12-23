package bench

import (
	"bytes"
	"context"
	"crypto/x509"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/ryftcore/dss-go/dss"
	gopkcs12 "software.sslmate.com/src/go-pkcs12"

	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/xmldsig"
)

func document(items int) []byte {
	var s strings.Builder
	s.WriteString(`<Order xmlns="urn:example:order" ID="order-1">`)
	for i := range items {
		fmt.Fprintf(&s, `<Line number="%d"><Item>Part %d</Item><Quantity>%d</Quantity></Line>`, i, i*7, i%9+1)
	}
	s.WriteString(`</Order>`)
	return []byte(s.String())
}

// goxmldsig refuses documents much larger than the second.
var documentItems = []int{10, 200}

type xmlLib struct {
	name   string
	sign   func(doc []byte) ([]byte, error)
	verify func(signed []byte) error
}

// Both write an enveloped RSA-SHA256 signature with exclusive canonicalization,
// and accept it from the one trusted certificate.
func xmlLibs() []xmlLib {
	id := rsaID()
	signing := must(dsig.NewSigningContext(id.key, [][]byte{id.cert.Raw}))
	signing.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	validation := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{id.cert}})
	return []xmlLib{
		{
			ours,
			func(doc []byte) ([]byte, error) {
				return xmldsig.Sign(doc, xmldsig.Signer{Key: id.key, Certificate: id.cert},
					&xmldsig.SignOptions{CanonicalizationMethod: "http://www.w3.org/2001/10/xml-exc-c14n#"})
			},
			func(signed []byte) error {
				_, err := xmldsig.Verify(signed, &xmldsig.VerifyOptions{Roots: []*x509.Certificate{id.cert}, AllowUnknownRevocation: true})
				return err
			},
		},
		{
			"goxmldsig",
			func(doc []byte) ([]byte, error) {
				tree := etree.NewDocument()
				if err := tree.ReadFromBytes(doc); err != nil {
					return nil, err
				}
				signed, err := signing.SignEnveloped(tree.Root())
				if err != nil {
					return nil, err
				}
				tree.SetRoot(signed)
				return tree.WriteToBytes()
			},
			func(signed []byte) error {
				tree := etree.NewDocument()
				if err := tree.ReadFromBytes(signed); err != nil {
					return err
				}
				_, err := validation.Validate(tree.Root())
				return err
			},
		},
	}
}

func TestXMLDSig(t *testing.T) {
	libs := xmlLibs()
	for _, w := range libs {
		signed, err := w.sign(document(documentItems[1]))
		ok(t, w.name+" sign", err)
		for _, r := range libs {
			ok(t, r.name+" verifies "+w.name, r.verify(signed))
		}
	}
}

func BenchmarkXMLDSig(b *testing.B) {
	libs := xmlLibs()
	for _, items := range documentItems {
		doc := document(items)
		signed := must(libs[0].sign(doc))
		var sign, verify []side
		for _, l := range libs {
			sign = append(sign, side{l.name, func() error { _, err := l.sign(doc); return err }})
			verify = append(verify, side{l.name, func() error { return l.verify(signed) }})
		}
		versus(b, "sign-"+sizeName(len(doc)), len(doc), sign...)
		versus(b, "verify-"+sizeName(len(doc)), len(doc), verify...)
	}
}

// adesID is a signer certificate with the usage a signature meant to bind its
// signer carries.
var adesID = sync.OnceValue(func() identity {
	return issue("AdES signer", rsaKey(), nil, false, x509.KeyUsageDigitalSignature|x509.KeyUsageContentCommitment)
})

type adesLib struct {
	name   string
	sign   func(content []byte) ([]byte, error)
	verify func(signed []byte) error
}

// Baseline B signatures, XAdES enveloped and CAdES enveloping, validated with
// the signer's certificate as the only anchor. dss-go builds the full ETSI
// reports on every validation; ours returns its result structure.
func adesLibs(format dss.Format) []adesLib {
	id := adesID()
	store := must(gopkcs12.Modern.Encode(id.key, id.cert, nil, password))
	signer := must(dss.OpenPKCS12Bytes(store, password))
	trusted := []*dss.CertificateToken{must(dss.LoadCertificateBytes(id.cert.Raw))}
	options := dss.SignOptions{Format: format, Level: dss.LevelB}
	if format == dss.FormatXAdES {
		options.Packaging = dss.PackagingEnveloped
	} else {
		options.Packaging = dss.PackagingEnveloping
	}
	mine := adesLib{
		name: ours,
		sign: func(content []byte) ([]byte, error) {
			if format == dss.FormatXAdES {
				return ades.SignXAdES(context.Background(), content, xmldsig.Signer{Key: id.key, Certificate: id.cert}, nil)
			}
			return ades.SignCAdES(context.Background(), content, cms.Signer{Key: id.key, Certificate: id.cert}, nil)
		},
		verify: func(signed []byte) error {
			options := &ades.VerifyOptions{Roots: []*x509.Certificate{id.cert}, AllowUnknownRevocation: true}
			if format == dss.FormatXAdES {
				_, err := ades.VerifyXAdES(signed, options)
				return err
			}
			_, err := ades.VerifyCAdES(signed, nil, options)
			return err
		},
	}
	name := "document.xml"
	if format == dss.FormatCAdES {
		name = "document.bin"
	}
	theirs := adesLib{
		name: "dssgo",
		sign: func(content []byte) ([]byte, error) {
			signed, err := dss.Sign(dss.NewDocument(name, content), signer, options)
			if err != nil {
				return nil, err
			}
			var out bytes.Buffer
			_, err = signed.WriteTo(&out)
			return out.Bytes(), err
		},
		verify: func(signed []byte) error {
			reports, err := dss.Validate(dss.NewDocument(name, signed), dss.ValidateOptions{TrustedCertificates: trusted})
			if err != nil {
				return err
			}
			if !reports.Valid() {
				return fmt.Errorf("dss-go: %+v", reports.Verdicts())
			}
			return nil
		},
	}
	return []adesLib{mine, theirs}
}

var adesFormats = []dss.Format{dss.FormatXAdES, dss.FormatCAdES}

func TestAdES(t *testing.T) {
	for _, format := range adesFormats {
		libs := adesLibs(format)
		for _, w := range libs {
			signed, err := w.sign(document(10))
			ok(t, string(format)+" "+w.name+" sign", err)
			for _, r := range libs {
				ok(t, string(format)+" "+r.name+" verifies "+w.name, r.verify(signed))
			}
		}
	}
}

func BenchmarkAdES(b *testing.B) {
	for _, format := range adesFormats {
		libs := adesLibs(format)
		doc := document(100)
		signed := must(libs[0].sign(doc))
		var sign, verify []side
		for _, l := range libs {
			sign = append(sign, side{l.name, func() error { _, err := l.sign(doc); return err }})
			verify = append(verify, side{l.name, func() error { return l.verify(signed) }})
		}
		versus(b, string(format)+"-sign", len(doc), sign...)
		versus(b, string(format)+"-verify", len(doc), verify...)
	}
}
