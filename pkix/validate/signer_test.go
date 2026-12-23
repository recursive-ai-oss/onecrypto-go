package validate_test

import (
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/ocsp"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
	"recursiveai.org/go/onecrypto/policy"
)

func refusing(a policy.Algorithm) *policy.Policy {
	p := policy.Standard()
	rule := p.Rules[a]
	rule.New, rule.Existing = policy.Rejected, policy.Rejected
	p.Rules[a] = rule
	return p
}

// A revocation from a signer of lists is not lost because the policy refuses
// the algorithm it is signed with.
func TestRefusedDelegatedRevocation(t *testing.T) {
	root := newRoot()
	leaf := endEntity(root)
	signer := issue("Root", &root, false, x509.KeyUsageCRLSign, now.Add(-day), now.Add(day))
	crlNumber++
	drev := must(pkix.CreateCRL(&pkix.CRLTemplate{
		ThisUpdate: now.Add(-day / 24), NextUpdate: now.Add(day), Number: big.NewInt(crlNumber),
		Entries: []pkix.RevocationEntry{{SerialNumber: leaf.c.SerialNumber, RevocationDate: now.Add(-day), Reason: pkix.ReasonKeyCompromise, HasReason: true}},
	}, signer.c, signer.k, &pkix.SignatureOptions{Hash: crypto.SHA384}))
	o := validate.Options{
		Anchors: validate.Anchors(root.c), Intermediates: []*pkix.Certificate{signer.c}, Time: now,
		CRLs: []*pkix.CRL{clean(root), drev}, Revocation: validate.RequireAll,
	}
	expect(t, "allowed", leaf.c, o, validate.Invalid, validate.RevocationRevoked)
	o.Policy = refusing(policy.SHA384)
	expect(t, "refused", leaf.c, o, validate.Indeterminate, validate.RevocationUnknown)

	// The same name under no certificate of the issuer says nothing.
	evil := stranger(x509.KeyUsageCRLSign)
	other := must(pkix.CreateCRL(&pkix.CRLTemplate{
		ThisUpdate: now.Add(-day / 24), NextUpdate: now.Add(day), Number: big.NewInt(1 << 20),
		Entries: []pkix.RevocationEntry{{SerialNumber: leaf.c.SerialNumber, RevocationDate: now.Add(-day)}},
	}, evil.c, evil.k, &pkix.SignatureOptions{Hash: crypto.SHA384}))
	o.CRLs, o.Intermediates = []*pkix.CRL{clean(root), other}, []*pkix.Certificate{evil.c}
	expect(t, "a stranger's list", leaf.c, o, validate.Valid, validate.RevocationGood)
}

// A signer of lists is judged when it signed, not at the reference time.
func TestNewerDelegatedCRLSigner(t *testing.T) {
	root := newRoot()
	leaf := endEntity(root)
	signer := issue("Root", &root, false, x509.KeyUsageCRLSign, now.Add(-5*day), now.Add(5*day))
	drev := list(signer, now.Add(-day/24), now.Add(day), 0, pkix.ReasonKeyCompromise, now.Add(-20*day), leaf.c)
	old := list(root, now.Add(-11*day), now.Add(day), 0, 0, now)
	o := validate.Options{
		Anchors: validate.Anchors(root.c), Intermediates: []*pkix.Certificate{signer.c},
		Time: now.Add(-10 * day), DataTime: now, PastTime: true,
		CRLs: []*pkix.CRL{old, drev}, Revocation: validate.RequireAll,
	}
	expect(t, "past time", leaf.c, o, validate.Invalid, validate.RevocationRevoked)
	o.PastTime, o.Freshness = false, validate.FreshnessSinceTime
	expect(t, "since time", leaf.c, o, validate.Invalid, validate.RevocationRevoked)

	// Such a signer shows nothing good unless a past time is asked.
	good := list(signer, now.Add(-day/24), now.Add(day), 0, 0, now)
	o.CRLs, o.Revocation = []*pkix.CRL{good}, validate.RequireNone
	expect(t, "a newer signer's good list", leaf.c, o, validate.Valid, validate.RevocationUnknown)
	o.PastTime = true
	expect(t, "the same for a past time", leaf.c, o, validate.Valid, validate.RevocationGood)
}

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

// Whoever holds the key of an expired responder can date an answer as it
// likes, so such an answer shows nothing good.
func TestExpiredResponderDoesNotVouch(t *testing.T) {
	root := newRoot()
	leaf := endEntity(root)
	expired := delegate(root, now.Add(-90*day), now.Add(-30*day), noCheck)
	old := now.Add(-40 * day)
	o := validate.Options{
		Anchors: validate.Anchors(root.c), Time: now, Revocation: validate.RequireAll, Freshness: validate.FreshnessAny,
		OCSP: []*pkix.OCSPBasicResponse{said(root, expired, leaf.c, pkix.OCSPGood, old, now.Add(day), expired.c)},
	}
	expect(t, "good", leaf.c, o, validate.Indeterminate, validate.RevocationUnknown)
	o.Time, o.DataTime, o.PastTime = now.Add(-45*day), now, true
	expect(t, "past time", leaf.c, o, validate.Valid, validate.RevocationGood)
	o.Time, o.PastTime = now, false
	o.OCSP = []*pkix.OCSPBasicResponse{said(root, expired, leaf.c, pkix.OCSPRevoked, old, now.Add(day), expired.c)}
	expect(t, "revoked", leaf.c, o, validate.Invalid, validate.RevocationRevoked)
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

// An answer about a responder that a limit kept from being checked is not
// passed over.
func TestLimitOnAnswerAboutResponder(t *testing.T) {
	root := newRoot()
	leaf := endEntity(root)
	responder := delegate(root, now.Add(-day), now.Add(day), noCheck)
	o := validate.Options{Anchors: validate.Anchors(root.c), Time: now, Revocation: validate.RequireNone, OCSP: []*pkix.OCSPBasicResponse{
		said(root, responder, leaf.c, pkix.OCSPGood, now, now.Add(day), responder.c),
		said(root, root, responder.c, pkix.OCSPRevoked, now, now.Add(day)),
	}}
	expect(t, "revoked responder", leaf.c, o, validate.Valid, validate.RevocationUnknown)
	for n := range 6 {
		o.Limits.MaxSignatures = n + 1
		if r, _ := validate.Validate(leaf.c, &o); r.Revocation == validate.RevocationGood {
			t.Errorf("MaxSignatures %d: good", n+1)
		}
	}
}

// Supplied data still revokes a certificate that is trusted by itself.
func TestRevokedAnchorTarget(t *testing.T) {
	root := newRoot()
	leaf := endEntity(root)
	o := validate.Options{Anchors: validate.Anchors(leaf.c, root.c), Time: now, Revocation: validate.RequireAll, CRLs: []*pkix.CRL{revoking(root, leaf.c)}}
	expect(t, "revoked", leaf.c, o, validate.Invalid, validate.RevocationRevoked)
	o.CRLs = []*pkix.CRL{clean(root)}
	expect(t, "good", leaf.c, o, validate.Valid, validate.RevocationGood)
	o.CRLs = nil
	r := expect(t, "no data", leaf.c, o, validate.Valid, validate.RevocationUnknown)
	if len(r.Findings) != 1 || r.Findings[0].Rule != validate.RuleRevocation || r.Findings[0].Outcome != validate.Warned {
		t.Errorf("findings: %v", r.Findings)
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
