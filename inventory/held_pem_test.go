package inventory

import (
	"encoding/asn1"
	"encoding/pem"
	"path/filepath"
	"testing"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/pkix"
)

// A BEGIN line inside a DER structure is not a block of the file.
func TestNoPEMInsideBinary(t *testing.T) {
	dir := t.TempDir()
	alice := issue(t, "alice", nil, false)
	stranger := issue(t, "stranger", nil, false)
	org := issue(t, "organisation", nil, false)
	sign := func(content []byte, p *pair) []byte {
		m, err := cms.SignBytes(content, []cms.Signer{signer(t, p)}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	inner := pem.EncodeToMemory(&pem.Block{Type: "CMS", Bytes: sign([]byte("OLD: pay 100\n"), alice)})
	outer := sign(append([]byte("quoted:\n"), inner...), stranger)
	q := Request{Verb: ReSign, Path: put(t, dir, "outer.p7m", outer), Replace: true,
		SignerCertificate: put(t, dir, "org.pem", org.cert.PEM()), SignerKey: put(t, dir, "org.key", keyPEM(t, org.key, "")),
		VerifyCertificates: []string{put(t, dir, "alice.pem", alice.cert.PEM())}}
	refused(t, dir, q, InvalidOriginal)
	// The block by itself is a message file.
	q.Path = put(t, dir, "inner.pem", inner)
	fix(t, q)

	// The same for the certificate that is reissued.
	_, ca, _, r := withCA(t)
	held := issue(t, "outer", ca, false, pkix.Extension{ID: asn1.ObjectIdentifier{2, 5, 29, 17},
		Value: alternativeName(t, "\n"+string(issue(t, "inner", ca, false).cert.PEM()))})
	r.Path = put(t, filepath.Dir(r.Path), "outer.cer", held.cert.Raw)
	if got := readCertificate(t, fix(t, r).Files[0]).Subject.String(); got != "CN=outer" {
		t.Fatal("reissued", got)
	}
}

// alternativeName is a subjectAltName with one rfc822Name.
func alternativeName(t *testing.T, name string) []byte {
	t.Helper()
	value, err := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 1, Bytes: []byte(name)}})
	if err != nil {
		t.Fatal(err)
	}
	return value
}
