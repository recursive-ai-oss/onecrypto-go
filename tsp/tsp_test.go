package tsp_test

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/tsp"
)

var policyID = []int{1, 3, 6, 1, 4, 1, 32473, 1}

func setup(t testing.TB) (*pkix.Identity, *tsp.Authority) {
	t.Helper()
	ca, err := pkix.CreateCA("Example Root")
	if err != nil {
		t.Fatal(err)
	}
	id, err := ca.IssueTimeStamping("Example TSA")
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(id.Certificate.Raw)
	if err != nil {
		t.Fatal(err)
	}
	return ca, &tsp.Authority{Certificate: c, Key: id.PrivateKey, TSAPolicy: policyID}
}

func TestVerify(t *testing.T) {
	ca, authority := setup(t)
	digest := sha256.Sum256([]byte("data"))
	q, err := tsp.NewRequest(crypto.SHA256, digest[:], nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := authority.Respond(q.Raw, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	o := &tsp.VerifyOptions{Validate: validate.Options{Anchors: validate.Anchors(ca.Certificate), AllowUnknownRevocation: true}}
	r, err := tsp.Verify(response, q, o)
	if err != nil || r.Trust != tsp.TrustedUnrevokedUnknown {
		t.Fatal(err, r.Findings)
	}
	if r, err := tsp.Verify(response, q, nil); err == nil || !r.Failed(tsp.RuleTrust) {
		t.Errorf("accepted without anchors: %v", err)
	}
	other := sha256.Sum256([]byte("other"))
	q2, err := tsp.NewRequest(crypto.SHA256, other[:], nil)
	if err != nil {
		t.Fatal(err)
	}
	r, err = tsp.Verify(response, q2, o)
	if !errors.Is(err, onecrypto.ErrTampered) || !r.Failed(tsp.RuleImprint) || !r.Failed(tsp.RuleNonce) {
		t.Errorf("other data: %v", err)
	}
	// No changed octet may change what an accepted token says.
	said := string(r.Info.Raw)
	for i := range response {
		changed := append([]byte(nil), response...)
		changed[i] ^= 1
		if r, err := tsp.Verify(changed, q, o); err == nil && string(r.Info.Raw) != said {
			t.Fatalf("octet %d changed the time-stamp and it is still accepted", i)
		}
	}
	for n := range response {
		if _, err := tsp.Verify(response[:n], q, o); err == nil {
			t.Fatalf("truncated to %d octets and accepted", n)
		}
	}
	refused, err := authority.Respond([]byte{1, 2, 3}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := tsp.ParseResponse(refused, policy.Limits{})
	if err != nil || parsed.Status != tsp.Rejection || parsed.Failures != tsp.BadDataFormat {
		t.Fatal(parsed, err)
	}
}

func TestClient(t *testing.T) {
	_, authority := setup(t)
	client := &tsp.Client{Send: func(_ context.Context, request []byte) ([]byte, error) {
		return authority.Respond(request, time.Time{})
	}}
	digest := sha256.Sum256([]byte("data"))
	token, err := client.Timestamp(context.Background(), crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	r, err := tsp.VerifyTokenDigest(token, crypto.SHA256, digest[:], &tsp.VerifyOptions{SignatureOnly: true})
	if err != nil || string(r.Info.Digest) != string(digest[:]) {
		t.Fatal(err)
	}
}

func FuzzParse(f *testing.F) {
	_, authority := setup(f)
	q, err := tsp.NewRequest(crypto.SHA256, make([]byte, 32), nil)
	if err != nil {
		f.Fatal(err)
	}
	response, err := authority.Respond(q.Raw, time.Time{})
	if err != nil {
		f.Fatal(err)
	}
	parsed, err := tsp.ParseResponse(response, policy.Limits{})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(q.Raw)
	f.Add(response)
	f.Add(parsed.Info.Raw)
	_, p, err := authority.Prepare(q.Raw, time.Time{})
	if err != nil {
		f.Fatal(err)
	}
	state, err := p.MarshalBinary()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(state)
	f.Fuzz(func(t *testing.T, data []byte) {
		if r, err := tsp.ParseRequest(data, policy.Limits{}); err == nil {
			if _, err := tsp.ParseRequest(r.Raw, policy.Limits{}); err != nil {
				t.Fatal(err)
			}
		}
		tsp.ParseResponse(data, policy.Limits{})
		tsp.ParseInfo(data, policy.Limits{})
		tsp.ParsePrepared(data, policy.Limits{})
	})
}

func Example() {
	ca, err := pkix.CreateCA("Example Root")
	if err != nil {
		log.Fatal(err)
	}
	id, err := ca.IssueTimeStamping("Example TSA")
	if err != nil {
		log.Fatal(err)
	}
	certificate, err := id.Certificate.X509()
	if err != nil {
		log.Fatal(err)
	}
	authority := &tsp.Authority{Certificate: certificate, Key: id.PrivateKey, TSAPolicy: policyID}

	digest := sha256.Sum256([]byte("a contract"))
	request, err := tsp.NewRequest(crypto.SHA256, digest[:], nil)
	if err != nil {
		log.Fatal(err)
	}
	response, err := authority.Respond(request.Raw, time.Time{})
	if err != nil {
		log.Fatal(err)
	}
	report, err := tsp.Verify(response, request, &tsp.VerifyOptions{
		Validate: validate.Options{Anchors: validate.Anchors(ca.Certificate), AllowUnknownRevocation: true},
	})
	// Without revocation data the authority is trusted with a warning.
	fmt.Println(report.Trust, err)
	// Output: warning <nil>
}
