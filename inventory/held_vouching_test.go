package inventory

import (
	"crypto/x509"
	"encoding/asn1"
	"testing"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/pkix"
)

// Nor does a DER certificate that the caller vouches with yield another one.
func TestNoPEMInsideVoucher(t *testing.T) {
	dir := t.TempDir()
	org := issue(t, "organisation", nil, false)
	rogue := issue(t, "rogue CA", nil, true)
	partner := issue(t, "partner", nil, false, pkix.Extension{ID: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1},
		Value: append([]byte{0x04, 0x82, byte(len(rogue.cert.PEM()) + 1>>8), byte(len(rogue.cert.PEM()) + 1), '\n'}, rogue.cert.PEM()...)})
	leaf := issue(t, "leaf", rogue, false)
	signed, err := cms.SignBytes([]byte("content"), []cms.Signer{signer(t, leaf)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	q := Request{Verb: ReSign, Path: put(t, dir, "leaf.p7m", signed), Replace: true,
		SignerCertificate: put(t, dir, "org.pem", org.cert.PEM()), SignerKey: put(t, dir, "org.key", keyPEM(t, org.key, "")),
		VerifyCertificates: []string{put(t, dir, "partner.cer", partner.cert.Raw)}}
	refused(t, dir, q, InvalidOriginal)
	q.VerifyCertificates = []string{put(t, dir, "rogue.pem", append([]byte("Certificate:\n    Data: ...\n"), rogue.cert.PEM()...))}
	fix(t, q)

}

// A signer known through a CA needs a certificate for signing.
func TestReSignPurpose(t *testing.T) {
	dir := t.TempDir()
	org := issue(t, "organisation", nil, false)
	ca := issue(t, "CA", nil, true)
	server := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1}
	for i, c := range []struct {
		extensions []pkix.Extension
		ok         bool
	}{
		{nil, true},
		{usages(t, x509.KeyUsageContentCommitment), true},
		{usages(t, x509.KeyUsageDigitalSignature, server, signingPurposes[2]), true},
		{usages(t, x509.KeyUsageDigitalSignature, server), false},
		{usages(t, x509.KeyUsageKeyEncipherment), false},
	} {
		leaf := issue(t, "leaf", ca, false, c.extensions...)
		signed, err := cms.SignBytes([]byte("content"), []cms.Signer{signer(t, leaf)}, nil)
		if err != nil {
			t.Fatal(err)
		}
		name := string(rune('a' + i))
		q := Request{Verb: ReSign, Path: put(t, dir, name+".p7m", signed), SignerCertificate: put(t, dir, "org.pem", org.cert.PEM()),
			SignerKey: put(t, dir, "org.key", keyPEM(t, org.key, "")), VerifyCertificates: []string{put(t, dir, "ca.pem", ca.cert.PEM())}}
		if c.ok {
			fix(t, q)
			continue
		}
		refused(t, dir, q, InvalidOriginal)
		q.VerifyCertificates = []string{put(t, dir, name+".pem", leaf.cert.PEM())}
		fix(t, q)
	}
}
