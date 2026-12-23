package validate_test

import (
	"crypto/x509"
	"encoding/asn1"
	"runtime"
	"strings"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/ocsp"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
)

// crowd is a genuine response repeated, and certificates that pass for its
// responder by name, with a long issuer name that is not the authority's.
func crowd(responses, fakes int) (party, validate.Options) {
	root := newRoot()
	leaf := endEntity(root)
	resp := responder(root, "resp", now.Add(-90*day), now.Add(50*day), noCheck)
	other := issue("elsewhere"+strings.Repeat("x", 4000), nil, true, x509.KeyUsageCertSign, now.Add(-day), now.Add(day))
	eku := must(pkix.ExtendedKeyUsageExtension([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 9}}))
	o := validate.Options{Anchors: validate.Anchors(root.c), Time: now, Revocation: validate.RequireAll}
	for range fakes {
		o.Intermediates = append(o.Intermediates, issue("resp", &other, false, x509.KeyUsageDigitalSignature, now.Add(-day), now.Add(day), eku).c)
	}
	o.Intermediates = append(o.Intermediates, resp.c)
	for i := range responses {
		o.OCSP = append(o.OCSP, ocspResponse(&ocsp.ResponseTemplate{Issuer: root.c, Responder: resp.c, ByName: true, Certificates: []*pkix.Certificate{},
			ProducedAt: now, Responses: []ocsp.SingleResponse{single(leaf.c, pkix.OCSPGood, now.Add(-time.Duration(i)*time.Second), now.Add(day))}}, resp))
	}
	return leaf, o
}

// A name is read once, however many responses and certificates it is matched
// in.
func TestResponderNamesReadOnce(t *testing.T) {
	leaf, o := crowd(60, 60)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	expect(t, "crowded", leaf.c, o, validate.Valid, validate.RevocationGood)
	runtime.ReadMemStats(&after)
	// Reading the long name for each of the 3600 pairs takes over 30 MB.
	if n := after.TotalAlloc - before.TotalAlloc; n > 12<<20 {
		t.Errorf("%d octets allocated", n)
	}
}

// Every pair of a response and a certificate counts against the limits.
func TestResponderPairsBounded(t *testing.T) {
	leaf, o := crowd(4, 60)
	o.Limits.MaxSearchSteps = 2
	r := expect(t, "over the bound", leaf.c, o, validate.Indeterminate, validate.RevocationUnknown)
	if !r.LimitReached {
		t.Error("the limit is not reported")
	}
	o.Limits.MaxSearchSteps = 0
	o.Budget = validate.NewBudget(0, 2)
	expect(t, "over the shared bound", leaf.c, o, validate.Indeterminate, validate.RevocationUnknown)
}
