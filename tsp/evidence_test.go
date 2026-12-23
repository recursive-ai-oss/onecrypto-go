package tsp_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/tsp"
)

// stamp returns an authority with the key usage, a token over "data" made a
// day ago, and the authority's certificate.
func stamp(t *testing.T, usage x509.KeyUsage) (*pkix.Identity, *pkix.Certificate, []byte, *tsp.Request) {
	t.Helper()
	ca, _ := setup(t)
	now := time.Now()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	name, _ := pkix.ParseNameString("CN=tsa")
	public, _ := pkix.NewPublicKeyInfo(k.Public())
	ku, _ := pkix.KeyUsageExtension(usage)
	eku, _ := pkix.ExtendedKeyUsageExtension([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}})
	eku.Critical = true
	// The root that CreateCA made is younger than the token would be.
	caCert, err := pkix.CreateCertificate(&pkix.CertificateTemplate{
		Subject: ca.Certificate.Subject, PublicKey: ca.Certificate.PublicKey, SerialNumber: big.NewInt(1),
		NotBefore: now.AddDate(0, -1, 0), NotAfter: now.AddDate(1, 0, 0), Extensions: ca.Certificate.Extensions,
	}, nil, ca.PrivateKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	ca = &pkix.Identity{Certificate: caCert, PrivateKey: ca.PrivateKey}
	c, err := pkix.CreateCertificate(&pkix.CertificateTemplate{
		Subject: name, PublicKey: public, SerialNumber: big.NewInt(77),
		NotBefore: now.AddDate(0, -1, 0), NotAfter: now.AddDate(0, 1, 0), Extensions: pkix.Extensions{ku, eku},
	}, ca.Certificate, ca.PrivateKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	x, err := c.X509()
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("data"))
	q, err := tsp.NewRequest(crypto.SHA256, digest[:], nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := (&tsp.Authority{Certificate: x, Key: k, TSAPolicy: policyID}).Respond(q.Raw, now.AddDate(0, 0, -1))
	if err != nil {
		t.Fatal(err)
	}
	return ca, c, response, q
}

func TestTokenIsOverTheData(t *testing.T) {
	ca, _, response, _ := stamp(t, x509.KeyUsageDigitalSignature)
	parsed, err := tsp.ParseResponse(response, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	o := &tsp.VerifyOptions{Validate: validate.Options{Anchors: validate.Anchors(ca.Certificate), AllowUnknownRevocation: true}}
	if _, err := tsp.VerifyToken(parsed.Token, []byte("data"), o); err != nil {
		t.Fatal(err)
	}
	digest, other := sha256.Sum256([]byte("data")), sha256.Sum256([]byte("other"))
	// A status that could not be checked is reported only when nothing else is
	// wrong.
	required := &tsp.VerifyOptions{Validate: validate.Options{Anchors: validate.Anchors(ca.Certificate)}}
	report, err := tsp.VerifyToken(parsed.Token, []byte("data"), required)
	if !errors.Is(err, validate.ErrRevocationUnknown) || report.Trust != tsp.TrustRevocationUnknown {
		t.Error("not checked:", report.Trust, err)
	}
	if _, err := tsp.VerifyToken(parsed.Token, []byte("other"), required); !errors.Is(err, onecrypto.ErrTampered) || errors.Is(err, validate.ErrRevocationUnknown) {
		t.Error("other data:", err)
	}
	if _, err := tsp.VerifyToken(parsed.Token, []byte("data"), &tsp.VerifyOptions{}); !errors.Is(err, validate.ErrNoTrustAnchors) {
		t.Error("no anchors:", err)
	}
	if _, err := tsp.VerifyTokenDigest(parsed.Token, crypto.SHA256, digest[:], o); err != nil {
		t.Fatal(err)
	}
	for name, got := range map[string]func() (*tsp.Report, error){
		"other data":   func() (*tsp.Report, error) { return tsp.VerifyToken(parsed.Token, []byte("other"), o) },
		"no data":      func() (*tsp.Report, error) { return tsp.VerifyToken(parsed.Token, nil, o) },
		"other digest": func() (*tsp.Report, error) { return tsp.VerifyTokenDigest(parsed.Token, crypto.SHA256, other[:], o) },
		"other hash":   func() (*tsp.Report, error) { return tsp.VerifyTokenDigest(parsed.Token, crypto.SHA384, digest[:], o) },
	} {
		if r, err := got(); !errors.Is(err, onecrypto.ErrTampered) || !r.Failed(tsp.RuleImprint) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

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

func TestAlgorithmsAtVerification(t *testing.T) {
	ca, _, response, q := stamp(t, x509.KeyUsageDigitalSignature)
	// SHA-256 ends between the time of the token and now.
	p := policy.Standard()
	rule := p.Rules[policy.SHA256]
	rule.ExistingRejectedFrom = time.Now().Add(-12 * time.Hour)
	p.Rules[policy.SHA256] = rule
	o := tsp.VerifyOptions{Validate: validate.Options{Anchors: validate.Anchors(ca.Certificate), AllowUnknownRevocation: true, Policy: p}}
	if _, err := tsp.Verify(response, q, &o); !errors.Is(err, onecrypto.ErrPolicy) {
		t.Errorf("judged at the token's own time only: %v", err)
	}
	// A proof that the token is older lets it be judged then.
	o.Validate.Time = time.Now().Add(-20 * time.Hour)
	if _, err := tsp.Verify(response, q, &o); err != nil {
		t.Error(err)
	}
}

func TestKeyUsageOfTheAuthority(t *testing.T) {
	for usage, want := range map[x509.KeyUsage]bool{
		x509.KeyUsageDigitalSignature:                                true,
		x509.KeyUsageContentCommitment:                               true,
		x509.KeyUsageKeyEncipherment:                                 false,
		x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment: false,
	} {
		ca, _, response, q := stamp(t, usage)
		r, err := tsp.Verify(response, q, &tsp.VerifyOptions{Validate: validate.Options{Anchors: validate.Anchors(ca.Certificate), AllowUnknownRevocation: true}})
		if (err == nil) != want || r.Failed(tsp.RuleCertificate) == want {
			t.Errorf("key usage %d: %v", usage, err)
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
