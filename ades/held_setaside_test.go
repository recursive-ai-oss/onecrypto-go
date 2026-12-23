package ades_test

import (
	"bytes"
	"testing"

	"recursiveai.org/go/onecrypto/ades"
)

// A list of the caller that cannot be checked leaves the status open, although
// an older one that can says good, and no option accepts that.
func TestUncheckedListIsNotAccepted(t *testing.T) {
	p := newPKI(t)
	doc := p.sign(t, invoice, nil)
	revoked, err := p.ca.Revoke(1, p.id.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	// ecdsa-with-SHA256 becomes an identifier that names nothing.
	algorithm := []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02}
	unknown := bytes.ReplaceAll(revoked.Raw, algorithm, append(algorithm[:len(algorithm)-1:len(algorithm)-1], 0x09))
	if bytes.Equal(unknown, revoked.Raw) {
		t.Fatal("no algorithm identifier")
	}
	o := p.trust()
	o.AllowUnknownRevocation = true
	if _, err := one(t, doc, o); err != nil {
		t.Fatal(err)
	}
	o.CRLs = append(o.CRLs, crls(unknown)...)
	s, err := one(t, doc, o)
	if err == nil || s.Indication != ades.Indeterminate || s.Revocation != ades.RevocationUnknown {
		t.Error(err, s.Indication, s.SubIndication, s.Revocation)
	}
}
