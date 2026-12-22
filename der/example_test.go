package der_test

import (
	"bytes"
	"encoding/asn1"
	"fmt"
	"io"

	"recursiveai.org/go/onecrypto/der"
)

func ExampleBuilder() {
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.OID(asn1.ObjectIdentifier{1, 2, 840, 113549})
		b.Int64(5)
	})
	out, err := b.Bytes()
	fmt.Printf("%x %v\n", out, err)
	// Output: 300b06062a864886f70d020105 <nil>
}

func ExampleParse() {
	// A SEQUENCE of indefinite length, as BER allows.
	e, _, err := der.Parse([]byte{0x30, 0x80, 0x02, 0x01, 0x07, 0x00, 0x00})
	if err != nil {
		fmt.Println(err)
		return
	}
	fields, _ := e.Children()
	v, _ := fields[0].Int64()
	fmt.Println(e.Indefinite, v)
	_, err = der.Options{DER: true}.Decode(e.Raw)
	fmt.Println(err)
	// Output:
	// true 7
	// der: DER forbids the indefinite length
}

func ExampleWriter_OctetString() {
	var buf bytes.Buffer
	w := der.NewWriter(&buf)
	s, _ := w.OctetString(der.ClassUniversal, der.TagOctetString, 4)
	io.WriteString(s, "streamed")
	s.Close()

	r := der.NewReader(&buf, der.Options{})
	h, _ := r.Next()
	v, _ := io.ReadAll(r.OctetString())
	fmt.Println(h.Indefinite, string(v))
	// Output: true streamed
}
