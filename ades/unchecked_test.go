package ades_test

import (
	"bytes"
	"crypto/x509"
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
)

func TestRevocationUnknownOnlyWhenAlone(t *testing.T) {
	p := newPKI(t)
	signed := p.sign(t, invoice, nil)
	o := &ades.VerifyOptions{Roots: []*x509.Certificate{p.root}}
	s, err := one(t, signed, o)
	if !errors.Is(err, validate.ErrRevocationUnknown) || s.Indication != ades.Indeterminate || s.SubIndication != ades.RevocationDataNotYetObtained ||
		s.Integrity != ades.Passed || s.Chain != ades.ChainRevocationUnknown || len(s.Chains) != 0 {
		t.Error("not checked:", s.Indication, s.SubIndication, s.Chain, err)
	}
	for name, o := range map[string]*ades.VerifyOptions{
		"unknown allowed": {Roots: o.Roots, AllowUnknownRevocation: true},
		"none required":   {Roots: o.Roots, Revocation: validate.RequireNone},
	} {
		if s, err := one(t, signed, o); err != nil || s.Chain != ades.ChainTrusted || s.Revocation != ades.RevocationUnknown {
			t.Error(name, err)
		}
	}
	if _, err := one(t, bytes.Replace(signed, []byte("100.00"), []byte("900.00"), 1), o); !errors.Is(err, onecrypto.ErrTampered) || errors.Is(err, validate.ErrRevocationUnknown) {
		t.Error("changed:", err)
	}
	other := newPKI(t)
	if _, err := one(t, signed, &ades.VerifyOptions{Roots: []*x509.Certificate{other.root}}); err == nil || errors.Is(err, validate.ErrRevocationUnknown) {
		t.Error("untrusted:", err)
	}
	revoked, err := p.ca.Revoke(0, p.id.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	o.CRLs = []*pkix.CRL{revoked}
	if _, err := one(t, signed, o); err == nil || errors.Is(err, validate.ErrRevocationUnknown) {
		t.Error("revoked:", err)
	}
	if _, err := one(t, signed, &ades.VerifyOptions{}); !errors.Is(err, validate.ErrNoTrustAnchors) {
		t.Error("no anchors:", err)
	}
}
