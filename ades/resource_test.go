package ades_test

import (
	"errors"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/xmldsig"
)

// Many signatures may name one Manifest whose entries name one large element:
// what that costs is bounded for the document, not for each signature.
func TestManifestWorkIsBoundedByDocument(t *testing.T) {
	p := newPKI(t)
	base := `<r><pad Id="pad">` + strings.Repeat("a", 64<<10) + `</pad></r>`
	entries := make([]xmldsig.SignReference, 16)
	for i := range entries {
		entries[i] = xmldsig.SignReference{URI: "#pad"}
	}
	signed, err := xmldsig.Sign([]byte(base), p.signer, &xmldsig.SignOptions{
		References: []xmldsig.SignReference{{URI: "#m", Transforms: []xmldsig.Transform{{Algorithm: xmldsig.ExclusiveC14N}}}},
		Objects:    []xmldsig.Object{{ManifestID: "m", Manifest: entries}},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := string(signed)
	i, j := strings.Index(s, "<ds:Signature "), strings.Index(s, "</ds:Signature>")+len("</ds:Signature>")
	sig := s[i:j]
	m0, m1 := strings.Index(sig, "<ds:Manifest"), strings.Index(sig, "</ds:Manifest>")+len("</ds:Manifest>")
	manifest := strings.Replace(sig[m0:m1], "<ds:Manifest", `<ds:Manifest xmlns:ds="`+xmldsig.Namespace+`"`, 1)
	sig = sig[:m0] + sig[m1:]
	many := []byte(s[:i] + manifest + strings.Repeat(sig, 8) + s[j:])

	// One signature's entries come to 1 MiB, those of all eight to 8 MiB.
	o := &ades.VerifyOptions{Limits: xmldsig.Limits{MaxDigested: 4 << 20}}
	if _, err := ades.VerifyXAdES(many, o); !errors.Is(err, onecrypto.ErrLimit) {
		t.Error("digested:", err)
	}
	// What is held of the entries is bounded as well.
	o = &ades.VerifyOptions{Limits: xmldsig.Limits{MaxSize: 1 << 20}}
	res, err := ades.VerifyXAdES(many, o)
	if res == nil || len(res.Signatures) != 8 {
		t.Fatal(err)
	}
	held := 0
	for _, x := range res.Signatures {
		for _, m := range x.Signature.Manifests {
			for _, r := range m.References {
				if !r.Valid {
					t.Fatal(r.Error)
				}
				held += len(r.Data)
			}
		}
	}
	if held == 0 || held > 1<<20 {
		t.Error("held:", held)
	}
}

// A time-stamp that cannot be read costs no canonicalization of what it would
// be over.
func TestUnreadableArchiveTimestampsAreCheap(t *testing.T) {
	p := newPKI(t)
	doc := p.sign(t, `<r><pad>`+strings.Repeat("a", 64<<10)+`</pad></r>`, nil)
	const stamp = `<x:ArchiveTimeStamp><x:EncapsulatedTimeStamp>AAAA</x:EncapsulatedTimeStamp></x:ArchiveTimeStamp>`
	stuffed := strings.Replace(string(doc), "</xades:QualifyingProperties>",
		`<x:UnsignedProperties xmlns:x="http://uri.etsi.org/01903/v1.3.2#"><x:UnsignedSignatureProperties>`+
			strings.Repeat(stamp, 32)+`</x:UnsignedSignatureProperties></x:UnsignedProperties></xades:QualifyingProperties>`, 1)
	o := p.trust()
	o.Limits.MaxDigested = 512 << 10
	if s, err := one(t, []byte(stuffed), o); err != nil || len(s.Timestamps) != 32 {
		t.Error(err)
	}
}
