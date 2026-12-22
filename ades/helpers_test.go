package ades_test

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/policy"
)

var policyLimits policy.Limits

func rawCertificates(list []*x509.Certificate) [][]byte {
	var out [][]byte
	for _, c := range list {
		out = append(out, c.Raw)
	}
	return out
}

// values is unsigned XAdES properties holding certificates and lists.
func values(certs, crls [][]byte) string {
	var b strings.Builder
	b.WriteString(`<x:UnsignedProperties xmlns:x="http://uri.etsi.org/01903/v1.3.2#"><x:UnsignedSignatureProperties><x:CertificateValues>`)
	for _, c := range certs {
		b.WriteString("<x:EncapsulatedX509Certificate>" + base64.StdEncoding.EncodeToString(c) + "</x:EncapsulatedX509Certificate>")
	}
	b.WriteString(`</x:CertificateValues><x:RevocationValues><x:CRLValues>`)
	for _, c := range crls {
		b.WriteString("<x:EncapsulatedCRLValue>" + base64.StdEncoding.EncodeToString(c) + "</x:EncapsulatedCRLValue>")
	}
	b.WriteString(`</x:CRLValues></x:RevocationValues></x:UnsignedSignatureProperties></x:UnsignedProperties>`)
	return b.String()
}

func stuff(doc []byte, fragment string) []byte {
	return []byte(strings.Replace(string(doc), "</xades:QualifyingProperties>", fragment+"</xades:QualifyingProperties>", 1))
}

func pdfSignature(contents, signed []byte) ades.PDFSignature {
	return ades.PDFSignature{
		Field: "Signature1", SubFilter: ades.SubFilterCAdES, Contents: contents,
		SignedContent: bytes.NewReader(signed), RevisionEnd: int64(len(signed)), SigningTime: time.Now(),
	}
}
