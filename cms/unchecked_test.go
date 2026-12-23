package cms_test

import (
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
)

// A status that could not be checked is an outcome of its own, reported only
// when nothing else is wrong.
func TestRevocationUnknownOnlyWhenAlone(t *testing.T) {
	msg, root, _, err := issuedMessage(false)
	if err != nil {
		t.Fatal(err)
	}
	opts := &cms.VerifyOptions{PKIXRoots: []*pkix.Certificate{root}}
	_, res, err := cms.VerifyBytes(msg, opts)
	s := res.Signers[0]
	if !errors.Is(err, validate.ErrRevocationUnknown) || !errors.Is(err, onecrypto.ErrPolicy) {
		t.Fatal("not checked:", err)
	}
	if !s.SignatureValid || s.Trusted() || s.Chain != cms.ChainRevocationUnknown || s.Revocation != cms.RevocationUnknown ||
		s.PKIXCertificate == nil || len(s.Chains) != 0 || checkStatus(s, "chain") != cms.CheckRevocationUnknown {
		t.Error("not checked:", s.SignatureValid, s.Chain, s.Revocation, s.Chains)
	}

	// A bad signature comes first.
	changed := append([]byte(nil), msg...)
	changed[len(changed)-1] ^= 1
	_, _, err = cms.VerifyBytes(changed, opts)
	if !errors.Is(err, onecrypto.ErrTampered) || errors.Is(err, validate.ErrRevocationUnknown) {
		t.Error("bad signature:", err)
	}
	// An untrusted signer is not "not checked".
	_, other, _, err := issuedMessage(false)
	if err != nil {
		t.Fatal(err)
	}
	_, res, err = cms.VerifyBytes(msg, &cms.VerifyOptions{PKIXRoots: []*pkix.Certificate{other}})
	if err == nil || errors.Is(err, validate.ErrRevocationUnknown) || res.Signers[0].Chain == cms.ChainRevocationUnknown {
		t.Error("untrusted:", err)
	}
	// Nor is a revoked one.
	revoked, revokedRoot, list, err := issuedMessage(true)
	if err != nil {
		t.Fatal(err)
	}
	_, res, err = cms.VerifyBytes(revoked, &cms.VerifyOptions{PKIXRoots: []*pkix.Certificate{revokedRoot}, CRLs: []*pkix.CRL{list}})
	if err == nil || errors.Is(err, validate.ErrRevocationUnknown) || res.Signers[0].Revocation != cms.RevocationRevoked {
		t.Error("revoked:", err)
	}
}
