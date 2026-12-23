package cms_test

import (
	"crypto"
	"encoding/asn1"
	"errors"
	"io"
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
	// Allowing an unknown status forgives neither a revocation that is found,
	// nor a list that says revoked and cannot be processed.
	_, res, err = cms.VerifyBytes(revoked, &cms.VerifyOptions{PKIXRoots: []*pkix.Certificate{revokedRoot}, CRLs: []*pkix.CRL{list}, AllowUnknownRevocation: true})
	if err == nil || res.Signers[0].Trusted() || res.Signers[0].Revocation != cms.RevocationRevoked {
		t.Error("revoked, unknown allowed:", err)
	}
	strange := pkix.Extension{ID: asn1.ObjectIdentifier{1, 2, 3, 4}, Critical: true, Value: []byte{5, 0}}
	unread, unreadRoot, list, err := issuedMessage(true, strange)
	if err != nil {
		t.Fatal(err)
	}
	_, res, err = cms.VerifyBytes(unread, &cms.VerifyOptions{PKIXRoots: []*pkix.Certificate{unreadRoot}, CRLs: []*pkix.CRL{list}, AllowUnknownRevocation: true})
	if !errors.Is(err, validate.ErrRevocationUnknown) || res.Signers[0].Trusted() || res.Signers[0].Revocation != cms.RevocationUnknown {
		t.Error("list not processed:", err)
	}
}

// used records whether a private key was asked for anything.
type used struct {
	crypto.Decrypter
	asked *bool
}

func (u used) Decrypt(r io.Reader, c []byte, o crypto.DecrypterOpts) ([]byte, error) {
	*u.asked = true
	return u.Decrypter.Decrypt(r, c, o)
}

// Content without a tag is read only when asked for, and refused before any
// private key is used.
func TestUnauthenticatedOnlyWhenAllowed(t *testing.T) {
	msg := read(t, "encrypted/rsa-v15-aes-256-cbc.der")
	key := recipientKey(t, "rsa")
	asked := false
	key.Key = used{key.Key.(crypto.Decrypter), &asked}
	_, _, err := cms.DecryptBytes(msg, []cms.RecipientKey{key}, nil)
	if !errors.Is(err, onecrypto.ErrPolicy) || asked {
		t.Fatal("by default:", err, asked)
	}
	_, res, err := cms.DecryptBytes(msg, []cms.RecipientKey{key}, cbc)
	if err != nil || res.Authenticated || !asked {
		t.Fatal("allowed:", err)
	}
}
