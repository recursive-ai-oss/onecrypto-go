package tsp_test

import (
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/tsp"
)

func TestHoldAfterTheStamp(t *testing.T) {
	ca, c, response, q := stamp(t, x509.KeyUsageDigitalSignature)
	now := time.Now()
	list := func(this time.Time, entries ...pkix.RevocationEntry) *pkix.CRL {
		l, err := pkix.CreateCRL(&pkix.CRLTemplate{ThisUpdate: this, NextUpdate: now.AddDate(0, 0, 1), Number: big.NewInt(this.Unix()), Entries: entries},
			ca.Certificate, ca.PrivateKey, nil)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	held := list(now.Add(-time.Minute), pkix.RevocationEntry{SerialNumber: c.SerialNumber, RevocationDate: now.Add(-time.Hour), Reason: pkix.ReasonCertificateHold, HasReason: true})
	// One that was current when the token was made shows the authority good.
	older := list(now.AddDate(0, 0, -2))
	for name, lists := range map[string][]*pkix.CRL{"the newer list": {held}, "with an older one": {older, held}} {
		for _, scope := range []validate.Scope{validate.RequireNone, validate.RequireAll} {
			r, err := tsp.Verify(response, q, &tsp.VerifyOptions{Validate: validate.Options{Anchors: validate.Anchors(ca.Certificate), CRLs: lists, Revocation: scope}})
			if err == nil || r.Trust != tsp.Untrusted || r.Path.Revocation != validate.RevocationRevoked {
				t.Errorf("%s, scope %d: %v, %v", name, scope, r.Trust, err)
			}
		}
	}
}

// A revocation the token itself carries counts beside the caller's older list.
func TestRevocationInTheToken(t *testing.T) {
	ca, c, response, _ := stamp(t, x509.KeyUsageDigitalSignature)
	now := time.Now()
	list := func(this time.Time, entries ...pkix.RevocationEntry) *pkix.CRL {
		l, err := pkix.CreateCRL(&pkix.CRLTemplate{ThisUpdate: this, NextUpdate: now.AddDate(0, 0, 1), Number: big.NewInt(this.Unix()), Entries: entries},
			ca.Certificate, ca.PrivateKey, nil)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	revoked := list(now.Add(-time.Minute), pkix.RevocationEntry{SerialNumber: c.SerialNumber, RevocationDate: now.Add(-48 * time.Hour), Reason: pkix.ReasonKeyCompromise, HasReason: true})
	parsed, err := tsp.ParseResponse(response, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	token, err := cms.Augment(parsed.Token, cms.Additions{CRLs: [][]byte{revoked.Raw}}, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	o := &tsp.VerifyOptions{Validate: validate.Options{Anchors: validate.Anchors(ca.Certificate), CRLs: []*pkix.CRL{list(now.AddDate(0, 0, -2))}}}
	r, err := tsp.VerifyToken(token, []byte("data"), o)
	if err == nil || r.Trust != tsp.Untrusted {
		t.Errorf("%v, %v", r.Trust, err)
	}
}
