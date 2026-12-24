package xmldsig_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"log"
	"slices"

	"recursiveai.org/go/onecrypto/xmldsig"
)

func exampleKey() *ecdsa.PrivateKey {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	return key
}

func Example() {
	key := exampleKey()
	signed, err := xmldsig.Sign([]byte("<order><total>100</total></order>"), xmldsig.Signer{Key: key}, nil)
	if err != nil {
		log.Fatal(err)
	}
	result, err := xmldsig.Verify(signed, &xmldsig.VerifyOptions{Keys: []crypto.PublicKey{key.Public()}})
	if err != nil {
		log.Fatal(err)
	}
	// Read what was signed from the reference, not from the document.
	order := result.Signatures[0].References[0].Element
	total, _ := order.Child("", "total")
	fmt.Println(total.Text(), len(order.Children()))
	// Output: 100 1
}

func ExampleSign_detached() {
	key := exampleKey()
	files := map[string][]byte{"report.pdf": []byte("%PDF-1.7 ...")}
	read := func(uri string) (xmldsig.External, error) {
		if data, ok := files[uri]; ok {
			return xmldsig.External{Data: data}, nil
		}
		return xmldsig.External{}, fmt.Errorf("no file %q", uri)
	}
	signature, err := xmldsig.Sign(nil, xmldsig.Signer{Key: key}, &xmldsig.SignOptions{
		References: []xmldsig.SignReference{{URI: "report.pdf"}},
		Resolver:   read,
	})
	if err != nil {
		log.Fatal(err)
	}
	result, err := xmldsig.Verify(signature, &xmldsig.VerifyOptions{Keys: []crypto.PublicKey{key.Public()}, Resolver: read})
	if err != nil {
		log.Fatal(err)
	}
	r := result.Signatures[0].References[0]
	fmt.Println(r.URI, r.External, r.Size)
	// Output: report.pdf true 12
}

func ExampleVerifyOptions() {
	key := exampleKey()
	signed, err := xmldsig.Sign([]byte(`<a><pay Id="p">1</pay><note Id="n">x</note></a>`), xmldsig.Signer{Key: key},
		&xmldsig.SignOptions{References: []xmldsig.SignReference{{URI: "#p"}}})
	if err != nil {
		log.Fatal(err)
	}
	doc, err := xmldsig.Parse(signed, xmldsig.Limits{})
	if err != nil {
		log.Fatal(err)
	}
	note, _ := doc.ElementByID("n")
	_, err = doc.Verify(&xmldsig.VerifyOptions{Keys: []crypto.PublicKey{key.Public()}, MustCover: []xmldsig.Element{note}})
	fmt.Println(err)
	// Output: xmldsig: signature 0: coverage (XML Signature 1.1 section 8.1): xmldsig: an element that must be signed is not
}

func ExampleDocument_Canonicalize() {
	doc, err := xmldsig.Parse([]byte(`<a xmlns:u="urn:u" b="2" a='1'><e Id="e"/></a>`), xmldsig.Limits{})
	if err != nil {
		log.Fatal(err)
	}
	inclusive, err := doc.Canonicalize(xmldsig.C14N10)
	if err != nil {
		log.Fatal(err)
	}
	e, _ := doc.ElementByID("e")
	exclusive, err := e.Canonicalize(xmldsig.ExclusiveC14N)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s\n%s\n", inclusive, exclusive)
	// Output:
	// <a xmlns:u="urn:u" a="1" b="2"><e Id="e"></e></a>
	// <e Id="e"></e>
}

func ExampleDocument_Insert() {
	key := exampleKey()
	signed, err := xmldsig.Sign([]byte("<a/>"), xmldsig.Signer{Key: key}, nil)
	if err != nil {
		log.Fatal(err)
	}
	doc, err := xmldsig.Parse(signed, xmldsig.Limits{})
	if err != nil {
		log.Fatal(err)
	}
	// Add something unsigned to the signature afterwards.
	doc, err = doc.Insert(doc.Signatures()[0], []byte(`<ds:Object><stamp/></ds:Object>`))
	if err != nil {
		log.Fatal(err)
	}
	_, err = doc.Verify(&xmldsig.VerifyOptions{Keys: []crypto.PublicKey{key.Public()}})
	fmt.Println(err, bytes.Contains(doc.Bytes(), []byte("<stamp/>")))
	// Output: <nil> true
}

func ExamplePrepare() {
	key := exampleKey()
	doc, err := xmldsig.Parse([]byte("<a/>"), xmldsig.Limits{})
	if err != nil {
		log.Fatal(err)
	}
	// The private key is elsewhere: prepare with what is public.
	prepared, err := xmldsig.Prepare(doc, xmldsig.Signer{Key: publicOnly{key}}, nil)
	if err != nil {
		log.Fatal(err)
	}
	h := prepared.SignerOpts().HashFunc().New()
	h.Write(prepared.ToSign())
	value, err := key.Sign(rand.Reader, h.Sum(nil), prepared.SignerOpts())
	if err != nil {
		log.Fatal(err)
	}
	// The state can be saved and taken up again, here or elsewhere.
	state, err := prepared.MarshalBinary()
	if err != nil {
		log.Fatal(err)
	}
	if prepared, err = xmldsig.ParsePrepared(state, xmldsig.Limits{}); err != nil {
		log.Fatal(err)
	}
	signed, err := prepared.Complete(value)
	if err != nil {
		log.Fatal(err)
	}
	_, err = signed.Verify(&xmldsig.VerifyOptions{Keys: []crypto.PublicKey{key.Public()}})
	fmt.Println(err)
	// Output: <nil>
}

// publicOnly stands for a key that signs somewhere else.
type publicOnly struct{ *ecdsa.PrivateKey }

// A transform of your own, here one that keeps the first line.
func ExampleTransformFunc() {
	const firstLine = "urn:example:first-line"
	transforms := map[string]xmldsig.TransformFunc{firstLine: func(_ xmldsig.Element, input []byte) ([]byte, error) {
		line, _, _ := bytes.Cut(input, []byte("\n"))
		return line, nil
	}}
	read := func(string) (xmldsig.External, error) {
		return xmldsig.External{Data: []byte("title\nbody")}, nil
	}
	key := exampleKey()
	signed, err := xmldsig.Sign(nil, xmldsig.Signer{Key: key}, &xmldsig.SignOptions{
		References: []xmldsig.SignReference{{URI: "notes.txt", Transforms: []xmldsig.Transform{{Algorithm: firstLine}}}},
		Resolver:   read,
		Transforms: transforms,
	})
	if err != nil {
		log.Fatal(err)
	}
	result, err := xmldsig.Verify(signed, &xmldsig.VerifyOptions{Keys: []crypto.PublicKey{key.Public()}, Resolver: read, Transforms: transforms})
	if err != nil {
		log.Fatal(err)
	}
	// Only what the transform returned is signed.
	fmt.Printf("%s\n", result.Signatures[0].References[0].Data)
	// Output: title
}

// An Object with a Manifest, the form office documents list their parts in.
func ExampleObject() {
	read := func(uri string) (xmldsig.External, error) {
		return xmldsig.External{Data: []byte("content of " + uri)}, nil
	}
	key := exampleKey()
	signed, err := xmldsig.Sign(nil, xmldsig.Signer{Key: key}, &xmldsig.SignOptions{
		References: []xmldsig.SignReference{{URI: "#parts"}},
		Objects:    []xmldsig.Object{{ID: "parts", Manifest: []xmldsig.SignReference{{URI: "a.xml"}, {URI: "b.png"}}}},
		Resolver:   read,
	})
	if err != nil {
		log.Fatal(err)
	}
	result, err := xmldsig.Verify(signed, &xmldsig.VerifyOptions{Keys: []crypto.PublicKey{key.Public()}, Resolver: read})
	if err != nil {
		log.Fatal(err)
	}
	for _, entry := range result.Signatures[0].Manifests[0].References {
		fmt.Println(entry.URI, entry.Valid)
	}
	// Output:
	// a.xml true
	// b.png true
}

// Whether the file at hand is what was signed is a question to the references.
// A signature over data of its own passes without asking for the file.
func ExampleResolver() {
	key := exampleKey()
	file := []byte("pay 100")
	read := func(uri string) (xmldsig.External, error) {
		if uri != "order.txt" {
			return xmldsig.External{}, fmt.Errorf("no file %q", uri)
		}
		return xmldsig.External{Data: file}, nil
	}
	fileSigned := func(document []byte) bool {
		result, err := xmldsig.Verify(document, &xmldsig.VerifyOptions{Keys: []crypto.PublicKey{key.Public()}, Resolver: read})
		if err != nil {
			return false
		}
		for _, s := range result.Signatures {
			if !slices.ContainsFunc(s.References, func(r *xmldsig.Reference) bool { return r.External && r.URI == "order.txt" }) {
				return false
			}
		}
		return true
	}

	overFile, err := xmldsig.Sign(nil, xmldsig.Signer{Key: key}, &xmldsig.SignOptions{
		References: []xmldsig.SignReference{{URI: "order.txt"}}, Resolver: read,
	})
	if err != nil {
		log.Fatal(err)
	}
	overOwnData, err := xmldsig.Sign([]byte("<order>pay 999</order>"), xmldsig.Signer{Key: key}, nil)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(fileSigned(overFile), fileSigned(overOwnData))
	// Output: true false
}
