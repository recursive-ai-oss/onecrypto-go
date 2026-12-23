package validate_test

import (
	"crypto"
	"crypto/x509"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/ocsp"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
	"recursiveai.org/go/onecrypto/policy"
)

func TestResponderStanding(t *testing.T) {
	root := newRoot()
	base := validate.Options{Anchors: validate.Anchors(root.c), Time: now, Revocation: validate.RequireAll}

	self := responder(root, "self", now.Add(-50*day), now.Add(50*day))
	o := base
	o.OCSP = []*pkix.OCSPBasicResponse{answer(root, self, self.c, pkix.OCSPGood, now, now, now.Add(day))}
	expect(t, "a responder vouching for itself", self.c, o, validate.Indeterminate, validate.RevocationUnknown)
	o.OCSP = []*pkix.OCSPBasicResponse{answer(root, self, self.c, pkix.OCSPRevoked, now, now, now.Add(day))}
	expect(t, "a responder revoking itself", self.c, o, validate.Invalid, validate.RevocationRevoked)

	leaf := endEntity(root)
	plain := responder(root, "plain", now.Add(-50*day), now.Add(50*day))
	good := answer(root, plain, leaf.c, pkix.OCSPGood, now, now, now.Add(day))
	o = base
	o.OCSP = []*pkix.OCSPBasicResponse{good}
	expect(t, "a responder of unknown status, required", leaf.c, o, validate.Indeterminate, validate.RevocationUnknown)
	o.Revocation = validate.RequireNone
	r := expect(t, "a responder of unknown status", leaf.c, o, validate.Valid, validate.RevocationGood)
	if len(r.Findings) != 1 || r.Findings[0].Outcome != validate.Warned {
		t.Errorf("no warning: %v", r.Findings)
	}
	o.Revocation = validate.RequireAll
	o.OCSP = []*pkix.OCSPBasicResponse{good, answer(root, root, plain.c, pkix.OCSPGood, now, now, now.Add(day))}
	expect(t, "the issuer answers for its responder", leaf.c, o, validate.Valid, validate.RevocationGood)
	o.OCSP = []*pkix.OCSPBasicResponse{good, answer(root, root, plain.c, pkix.OCSPRevoked, now, now, now.Add(day))}
	expect(t, "the issuer says its responder is revoked", leaf.c, o, validate.Indeterminate, validate.RevocationUnknown)
}

func TestCompromisedSigners(t *testing.T) {
	root := newRoot()
	leaf := endEntity(root)
	bad := responder(root, "bad", now.Add(-90*day), now.Add(50*day))
	signer := issue("Root", &root, false, x509.KeyUsageCRLSign, now.Add(-90*day), now.Add(50*day))
	gone := list(root, now.Add(-time.Hour), now.Add(day), 0, pkix.ReasonKeyCompromise, now.Add(-5*day), bad.c, signer.c)
	past := validate.Options{Anchors: validate.Anchors(root.c), Time: now.Add(-10 * day), DataTime: now, PastTime: true,
		PastTimeAllReasons: true, Freshness: validate.FreshnessSinceTime, Revocation: validate.RequireAll}

	o := past
	o.CRLs = []*pkix.CRL{gone}
	o.OCSP = []*pkix.OCSPBasicResponse{answer(root, bad, leaf.c, pkix.OCSPGood, now, now, now.Add(day))}
	r, _ := validate.Validate(leaf.c, &o)
	if r.Chain[0].Revocation.OCSP != nil {
		t.Error("a compromised responder vouched")
	}

	o = past
	o.CRLs = []*pkix.CRL{gone, list(signer, now.Add(-time.Hour), now.Add(day), 0, 0, now, endEntity(root).c)}
	o.Intermediates = []*pkix.Certificate{signer.c}
	r, _ = validate.Validate(leaf.c, &o)
	for _, l := range r.Chain[0].Revocation.CRLs {
		if l == o.CRLs[1] {
			t.Error("the list of a compromised signer was relied on")
		}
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

// The issuer's answer that its responder is revoked counts, although the
// policy refuses the algorithm it is signed with.
func TestRefusedResponderRevocation(t *testing.T) {
	root := newRoot()
	leaf := endEntity(root)
	for _, more := range [][]pkix.Extension{{noCheck}, nil} {
		resp := delegate(root, now.Add(-90*day), now.Add(50*day), more...)
		about := single(resp.c, pkix.OCSPRevoked, now, now.Add(day))
		raw := must(ocsp.CreateResponse(&ocsp.ResponseTemplate{Issuer: root.c, Responder: root.c, ProducedAt: now,
			Responses: []ocsp.SingleResponse{about}}, root.k, &pkix.SignatureOptions{Hash: crypto.SHA384}))
		o := validate.Options{Anchors: validate.Anchors(root.c), Time: now, Revocation: validate.RequireAll,
			OCSP: []*pkix.OCSPBasicResponse{must(pkix.ParseOCSPResponse(raw, nil)).Basic,
				said(root, resp, leaf.c, pkix.OCSPGood, now, now.Add(day), resp.c)}}
		o.Policy = refusing(policy.SHA384)
		expect(t, "refused answer about the responder", leaf.c, o, validate.Indeterminate, validate.RevocationUnknown)
	}
}

func refusing(a policy.Algorithm) *policy.Policy {
	p := policy.Standard()
	rule := p.Rules[a]
	rule.New, rule.Existing = policy.Rejected, policy.Rejected
	p.Rules[a] = rule
	return p
}
