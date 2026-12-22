package ades_test

import (
	"context"
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/xmldsig"
)

// A signature shaped like that of an Office document: the parts are listed in a
// Manifest, and SignedInfo signs that.
func TestManifestEntriesMustHold(t *testing.T) {
	p := newPKI(t)
	part := []byte("the real part")
	give := func(data string) xmldsig.Resolver {
		return func(string) (xmldsig.External, error) { return xmldsig.External{Data: []byte(data)}, nil }
	}
	doc, err := ades.SignXAdES(context.Background(), nil, p.signer, &ades.XAdESOptions{
		Resolver:   give(string(part)),
		References: []xmldsig.SignReference{{URI: "#pkg", Transforms: []xmldsig.Transform{{Algorithm: xmldsig.ExclusiveC14N}}}},
		Objects:    []xmldsig.Object{{ID: "pkg", Manifest: []xmldsig.SignReference{{URI: "/word/document.xml"}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		resolver   xmldsig.Resolver
		indication ades.Indication
		sub        ades.SubIndication
		category   error
	}{
		"changed part": {give("forged"), ades.TotalFailed, ades.HashFailure, onecrypto.ErrTampered},
		"no resolver":  {nil, ades.Indeterminate, ades.SignedDataNotFound, onecrypto.ErrUnsupported},
		"part missing": {func(string) (xmldsig.External, error) { return xmldsig.External{}, errors.New("no such part") },
			ades.Indeterminate, ades.SignedDataNotFound, onecrypto.ErrUnsupported},
	} {
		v := p.trust()
		v.Resolver = c.resolver
		s, err := one(t, doc, v)
		if s.Indication != c.indication || s.SubIndication != c.sub || !errors.Is(err, c.category) || s.Integrity != ades.Failed || s.Level != ades.LevelNone {
			t.Error(name, s.Indication, s.SubIndication, s.Integrity, err)
		}
		if c.category != onecrypto.ErrTampered && errors.Is(s.Signature.Manifests[0].References[0].Error, onecrypto.ErrTampered) {
			t.Error(name, "reported as tampering")
		}
		v.AllowBrokenManifests = true
		s, err = one(t, doc, v)
		if err != nil || s.Signature.Manifests[0].References[0].Valid {
			t.Error(name, "allowed:", err)
		}
	}
	v := p.trust()
	v.Resolver = give(string(part))
	if _, err := one(t, doc, v); err != nil {
		t.Error(err)
	}
}
