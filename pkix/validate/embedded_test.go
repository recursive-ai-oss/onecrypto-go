package validate_test

import (
	"crypto/x509"
	"testing"

	"recursiveai.org/go/onecrypto/ocsp"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
)

// Embedded lists and certificates of the CA's name cannot use up the work the
// caller's list about the CA needs.
func TestEmbeddedDataCannotSpendTheCallersBudget(t *testing.T) {
	root := newRoot()
	ca := issue("CA", &root, true, x509.KeyUsageCertSign|x509.KeyUsageCRLSign, now.Add(-90*day), now.Add(90*day))
	leaf := endEntity(ca)
	intermediates := []*pkix.Certificate{ca.c}
	for range 8 {
		intermediates = append(intermediates, issue("CA", nil, true, x509.KeyUsageCRLSign, now.Add(-day), now.Add(day)).c)
	}
	evil := issue("CA", nil, true, x509.KeyUsageCRLSign, now.Add(-day), now.Add(day))
	var junk []*pkix.CRL
	for range 255 {
		junk = append(junk, clean(evil))
	}
	o := validate.Options{
		Anchors: validate.Anchors(root.c), Intermediates: intermediates, Time: now,
		CRLs: []*pkix.CRL{revoking(root, ca.c), clean(ca)}, EmbeddedCRLs: junk,
		Revocation: validate.RequireAll, AllowUnknownRevocation: true,
	}
	// The junk leaves the leaf undecided, and the CA is still found revoked.
	r := expect(t, "revoked CA", leaf.c, o, validate.Indeterminate, validate.RevocationRevoked)
	if len(r.Chain) != 3 || r.Chain[1].Revocation.Status != validate.RevocationRevoked {
		t.Fatalf("chain: %v", r.Findings)
	}

	// The leaf's unknown status is one of data not read, which is never
	// accepted and says so; the CA's, with no data about it, is ordinary.
	o.CRLs = []*pkix.CRL{clean(ca)}
	r = expect(t, "limit", leaf.c, o, validate.Indeterminate, validate.RevocationUnknown)
	if x := r.Chain[0].Revocation; !x.LimitReached || x.Unread == "" {
		t.Errorf("the leaf's status does not say a limit left data unread: %+v", x)
	}
	if x := r.Chain[1].Revocation; x.LimitReached || x.Unread != "" {
		t.Errorf("ordinary unknown marked: %+v", x)
	}
	o.EmbeddedCRLs = nil
	expect(t, "no junk", leaf.c, o, validate.Valid, validate.RevocationUnknown)
}

func TestEmbeddedListsDoNotCountAgainstTheCallersResponse(t *testing.T) {
	root := newRoot()
	leaf := endEntity(root)
	s := ocsp.SingleResponse{Certificate: leaf.c}
	s.Status, s.ThisUpdate, s.NextUpdate, s.RevokedAt = pkix.OCSPRevoked, now.Add(-day/24), now.Add(day), now.Add(-day)
	response := ocspResponse(&ocsp.ResponseTemplate{Issuer: root.c, ProducedAt: now, Responses: []ocsp.SingleResponse{s}}, root)
	var old []*pkix.CRL
	for range 70 {
		old = append(old, clean(root))
	}
	o := validate.Options{
		Anchors: validate.Anchors(root.c), Time: now,
		OCSP: []*pkix.OCSPBasicResponse{response}, EmbeddedCRLs: old,
	}
	expect(t, "revoked", leaf.c, o, validate.Invalid, validate.RevocationRevoked)

	// Embedded data revokes like any other.
	o.OCSP, o.EmbeddedOCSP, o.EmbeddedCRLs = nil, []*pkix.OCSPBasicResponse{response}, []*pkix.CRL{clean(root)}
	expect(t, "embedded response", leaf.c, o, validate.Invalid, validate.RevocationRevoked)
	o.EmbeddedOCSP, o.EmbeddedCRLs = nil, []*pkix.CRL{revoking(root, leaf.c)}
	expect(t, "embedded list", leaf.c, o, validate.Invalid, validate.RevocationRevoked)
}
