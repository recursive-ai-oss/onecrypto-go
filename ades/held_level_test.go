package ades_test

import (
	"context"
	"crypto/x509"
	"testing"

	"recursiveai.org/go/onecrypto/ades"
)

// A level is not claimed without the revocation data it rests on.
func TestLevelLTNeedsRevocationData(t *testing.T) {
	p := newPKI(t)
	anchors := &ades.VerifyOptions{Roots: []*x509.Certificate{p.root}}
	o := &ades.XAdESOptions{Level: ades.LevelLT, Timestamper: p.tsa, Validation: anchors}
	if out, err := ades.SignXAdES(context.Background(), []byte(invoice), p.signer, o); err == nil || out != nil {
		t.Error("signed", err)
	}
}
