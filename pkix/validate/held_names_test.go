package validate_test

import (
	"crypto/x509"
	"encoding/asn1"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
)

func TestNameConstraintWork(t *testing.T) {
	root := newRoot()
	tlv := func(tag byte, b []byte) []byte {
		if n := len(b); n >= 128 {
			return append([]byte{tag, 0x83, byte(n >> 16), byte(n >> 8), byte(n)}, b...)
		}
		return append([]byte{tag, byte(len(b))}, b...)
	}
	var subtrees []byte
	for range 500 {
		subtrees = append(subtrees, tlv(0x30, tlv(0x82, []byte("x.test")))...)
	}
	constraints := pkix.Extension{ID: asn1.ObjectIdentifier{2, 5, 29, 30}, Critical: true, Value: tlv(0x30, tlv(0xa1, subtrees))}
	ca := issue("sub", &root, true, x509.KeyUsageCertSign, now.Add(-day), now.Add(day), constraints)
	name := must(pkix.SubjectAltNameExtension([]pkix.GeneralName{{Kind: pkix.DNSName, Text: strings.Repeat("Abcdefgh.", 100_000) + "com"}}))
	leaf := issue("big", &ca, false, x509.KeyUsageDigitalSignature, now.Add(-day), now.Add(day), name)
	r, _ := validate.Validate(leaf.c, &validate.Options{Anchors: validate.Anchors(root.c), Intermediates: []*pkix.Certificate{ca.c}, Time: now})
	if !r.Failed(validate.RuleLimit) {
		t.Errorf("a long name against many subtrees is not charged by its length: %v", r.Findings)
	}
}
