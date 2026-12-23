package validate_test

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/ocsp"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
)

// Only the later of a delta list and a complete list says whether a hold
// stands.
func TestDeltaOrder(t *testing.T) {
	root := newRoot()
	leaf := endEntity(root)
	o := validate.Options{Anchors: validate.Anchors(root.c), Time: now, Revocation: validate.RequireAll}

	// #n complete: on hold. #n+1 delta: released. #n+2 complete: on hold.
	base := crlNumber + 1
	crlNumber++
	released := list(root, now.Add(-day/12), now.Add(day), base, pkix.ReasonRemoveFromCRL, now.Add(-day), leaf.c)
	held := list(root, now.Add(-day/24), now.Add(day), 0, pkix.ReasonCertificateHold, now.Add(-day), leaf.c)
	o.CRLs = []*pkix.CRL{held, released}
	expect(t, "an older release", leaf.c, o, validate.Invalid, validate.RevocationRevoked)

	// The other way: a delta's hold that a later complete list no longer has.
	base = crlNumber + 1
	crlNumber++
	hold := list(root, now.Add(-day/12), now.Add(day), base, pkix.ReasonCertificateHold, now.Add(-day), leaf.c)
	later := list(root, now.Add(-day/24), now.Add(day), 0, 0, now)
	o.CRLs = []*pkix.CRL{later, hold}
	expect(t, "an older hold", leaf.c, o, validate.Valid, validate.RevocationGood)
	o.CRLs = []*pkix.CRL{hold}
	expect(t, "the hold alone", leaf.c, o, validate.Invalid, validate.RevocationRevoked)
}

func delegate(by party, from, to time.Time, more ...pkix.Extension) party {
	more = append(more, must(pkix.ExtendedKeyUsageExtension([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 9}})))
	return issue("responder", &by, false, x509.KeyUsageDigitalSignature, from, to, more...)
}

var noCheck = pkix.Extension{ID: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 5}, Value: []byte{5, 0}}

func said(issuer, signer party, target *pkix.Certificate, status pkix.OCSPCertStatus, produced, next time.Time, certs ...*pkix.Certificate) *pkix.OCSPBasicResponse {
	s := ocsp.SingleResponse{Certificate: target}
	s.Status, s.ThisUpdate, s.NextUpdate = status, produced, next
	if status == pkix.OCSPRevoked {
		s.RevokedAt = produced.Add(-time.Hour)
	}
	return ocspResponse(&ocsp.ResponseTemplate{Issuer: issuer.c, Responder: signer.c, ProducedAt: produced, Responses: []ocsp.SingleResponse{s}, Certificates: certs}, signer)
}

func TestUncheckedResponderIsMarked(t *testing.T) {
	root := newRoot()
	leaf := endEntity(root)
	responder := delegate(root, now.Add(-day), now.Add(day))
	r := must(validate.CheckOCSP(said(root, responder, leaf.c, pkix.OCSPGood, now, now.Add(day), responder.c), leaf.c, root.c, &validate.Options{Time: now, Revocation: validate.RequireNone}))
	if r.Status != validate.RevocationGood || !r.ResponderUnchecked {
		t.Errorf("%v, unchecked %v", r.Status, r.ResponderUnchecked)
	}
	// By default a known status is required, which such an answer is not.
	r = must(validate.CheckOCSP(said(root, responder, leaf.c, pkix.OCSPGood, now, now.Add(day), responder.c), leaf.c, root.c, &validate.Options{Time: now}))
	if r.Status != validate.RevocationUnknown || !r.ResponderUnchecked {
		t.Errorf("by default: %v, unchecked %v", r.Status, r.ResponderUnchecked)
	}
}

// Certificates of a responder's name are matched against a response only so
// far.
func TestResponderCandidatesAreBounded(t *testing.T) {
	root := newRoot()
	leaf := endEntity(root)
	responder := delegate(root, now.Add(-day), now.Add(day), noCheck)
	var same []*pkix.Certificate
	for range 5 {
		other := stranger(x509.KeyUsageCertSign)
		same = append(same, delegate(other, now.Add(-day), now.Add(day)).c)
	}
	// Their issuer has the root's name, and their subject the responder's.
	s := ocsp.SingleResponse{Certificate: leaf.c}
	s.Status, s.ThisUpdate, s.NextUpdate = pkix.OCSPGood, now, now.Add(day)
	response := ocspResponse(&ocsp.ResponseTemplate{Issuer: root.c, Responder: responder.c, ByName: true, ProducedAt: now,
		Responses: []ocsp.SingleResponse{s}, Certificates: []*pkix.Certificate{}}, responder)
	o := validate.Options{Anchors: validate.Anchors(root.c), Time: now, OCSP: []*pkix.OCSPBasicResponse{response},
		Intermediates: append(same, responder.c)}
	expect(t, "found", leaf.c, o, validate.Valid, validate.RevocationGood)
	o.Limits.MaxCandidates = 4
	r := expect(t, "bounded", leaf.c, o, validate.Indeterminate, validate.RevocationUnknown)
	if !r.LimitReached {
		t.Error("the limit is not reported")
	}
}

// A serial number listed twice makes a list unusable, however it is found.
func TestDuplicateSerial(t *testing.T) {
	root := newRoot()
	leaf, other := endEntity(root), endEntity(root)
	o := validate.Options{Anchors: validate.Anchors(root.c), Time: now, CRLs: []*pkix.CRL{revoking(root, other.c, other.c)}}
	expect(t, "duplicate", leaf.c, o, validate.Indeterminate, validate.RevocationUnknown)
}

// A name too long for the work limit is reported as a limit.
func TestNameLimitIsALimit(t *testing.T) {
	root := newRoot()
	constraints := pkix.Extension{ID: asn1.ObjectIdentifier{2, 5, 29, 30}, Critical: true,
		Value: []byte{0x30, 12, 0xa1, 10, 0x30, 8, 0x82, 6, 'x', '.', 't', 'e', 's', 't'}}
	ca := issue("sub", &root, true, x509.KeyUsageCertSign, now.Add(-day), now.Add(day), constraints)
	name := must(pkix.SubjectAltNameExtension([]pkix.GeneralName{{Kind: pkix.DNSName, Text: "a.example"}}))
	leaf := issue("named", &ca, false, x509.KeyUsageDigitalSignature, now.Add(-day), now.Add(day), name)
	o := validate.Options{Anchors: validate.Anchors(root.c), Intermediates: []*pkix.Certificate{ca.c}, Time: now}
	o.Limits.MaxNameChecks = 1
	r, err := validate.Validate(leaf.c, &o)
	if !r.LimitReached || !errors.Is(err, onecrypto.ErrLimit) {
		t.Errorf("%v, %v", r.LimitReached, err)
	}
}
