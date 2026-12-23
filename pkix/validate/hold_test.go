package validate_test

import (
	"crypto/x509"
	"encoding/asn1"
	"math/big"
	"slices"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/ocsp"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
)

// holdList is a list to be: a complete one, issued at this with a day to run,
// that names the certificate when reason is not nil.
type holdList struct {
	this, next time.Time
	number     int64
	base       int64
	reason     *pkix.RevocationReason
	noReason   bool
	at         time.Time
	scope      *pkix.IssuingDistributionPoint
	extensions pkix.Extensions
}

func (l holdList) sign(by party, c *pkix.Certificate) *pkix.CRL {
	t := &pkix.CRLTemplate{ThisUpdate: l.this, NextUpdate: l.next, Number: big.NewInt(l.number), Scope: l.scope, Extensions: l.extensions}
	if t.NextUpdate.IsZero() {
		t.NextUpdate = now.Add(day)
	}
	if l.base != 0 {
		t.BaseNumber = big.NewInt(l.base)
	}
	if l.reason != nil || l.noReason {
		e := pkix.RevocationEntry{SerialNumber: c.SerialNumber, RevocationDate: l.at}
		if l.at.IsZero() {
			e.RevocationDate = now.Add(-10 * day)
		}
		if l.reason != nil {
			e.Reason, e.HasReason = *l.reason, true
		}
		t.Entries = []pkix.RevocationEntry{e}
	}
	return must(pkix.CreateCRL(t, by.c, by.k, nil))
}

// A later complete list that no longer has a certificate ends its hold (RFC
// 5280 5.3.1, 6.3.3), and nothing else.
func TestHoldLifted(t *testing.T) {
	root := newRoot()
	leaf := endEntity(root)
	hold, compromise, superseded := pkix.ReasonCertificateHold, pkix.ReasonKeyCompromise, pkix.ReasonSuperseded
	// The same name as the root, with a key of its own.
	second := issue("Root", &root, false, x509.KeyUsageCRLSign, now.Add(-50*day), now.Add(50*day))
	stranger := issue("Root", nil, true, x509.KeyUsageCRLSign, now.Add(-50*day), now.Add(50*day))

	held := holdList{this: now.Add(-2 * day), number: 10, reason: &hold}
	clear := holdList{this: now.Add(-day), number: 11}
	before := holdList{this: now.Add(-4 * day), number: 1}
	with := func(l holdList, change func(*holdList)) holdList {
		change(&l)
		return l
	}
	some := &pkix.IssuingDistributionPoint{HasReasons: true, OnlySomeReasons: pkix.FlagCertificateHold | pkix.FlagKeyCompromise}
	users := &pkix.IssuingDistributionPoint{OnlyUserCerts: true}
	cas := &pkix.IssuingDistributionPoint{OnlyCACerts: true}
	unknown := pkix.Extensions{{ID: asn1.ObjectIdentifier{1, 2, 3, 4}, Critical: true, Value: []byte{5, 0}}}

	for _, c := range []struct {
		name        string
		held, clear holdList
		by          party
		lifted      bool
	}{
		{"a later list without it", held, clear, root, true},
		{"equal thisUpdate", held, with(clear, func(l *holdList) { l.this = held.this }), root, false},
		{"older by thisUpdate, later by number", held, with(clear, func(l *holdList) { l.this = now.Add(-3 * day) }), root, false},
		{"later by thisUpdate, older by number", held, with(clear, func(l *holdList) { l.number = 9 }), root, false},
		{"equal number", held, with(clear, func(l *holdList) { l.number = 10 }), root, false},
		{"not current", held, with(clear, func(l *holdList) { l.next = now.Add(-time.Hour) }), root, false},
		{"issued in the future", held, with(clear, func(l *holdList) { l.this = now.Add(time.Hour) }), root, false},
		{"unknown critical extension", held, with(clear, func(l *holdList) { l.extensions = unknown }), root, false},
		{"a delta list without it", held, with(clear, func(l *holdList) { l.base = 10 }), root, false},
		{"another key of the name", held, clear, second, false},
		{"a stranger's key", held, clear, stranger, false},
		{"only some reasons", held, with(clear, func(l *holdList) { l.scope = some }), root, false},
		{"only user certificates", held, with(clear, func(l *holdList) { l.scope = users }), root, false},
		{"only CA certificates", held, with(clear, func(l *holdList) { l.scope = cas }), root, false},
		{"both of one partition", with(held, func(l *holdList) { l.scope = users }), with(clear, func(l *holdList) { l.scope = users }), root, true},
		{"a full list after a partition", with(held, func(l *holdList) { l.scope = users }), clear, root, true},
		{"another partition", with(held, func(l *holdList) { l.scope = some }), with(clear, func(l *holdList) { l.scope = users }), root, false},
		{"key compromise", with(held, func(l *holdList) { l.reason = &compromise }), clear, root, false},
		{"superseded", with(held, func(l *holdList) { l.reason = &superseded }), clear, root, false},
		{"no reason", with(held, func(l *holdList) { l.reason, l.noReason = nil, true }), clear, root, false},
	} {
		// An older list of the root lets the other signer be checked.
		lists := []*pkix.CRL{c.held.sign(root, leaf.c), c.clear.sign(c.by, leaf.c), before.sign(root, leaf.c)}
		for range 2 {
			o := validate.Options{
				Anchors: validate.Anchors(root.c), Intermediates: []*pkix.Certificate{second.c},
				Time: now, Revocation: validate.RequireAll, CRLs: lists,
			}
			r, _ := validate.Validate(leaf.c, &o)
			want, verdict := validate.RevocationRevoked, validate.Invalid
			if c.lifted {
				want, verdict = validate.RevocationGood, validate.Valid
			}
			if r.Revocation != want || r.Verdict != verdict {
				t.Errorf("%s: %v, %v; want %v, %v", c.name, r.Verdict, r.Revocation, verdict, want)
			}
			slices.Reverse(lists)
		}
	}

	// The signer of both lists need not be the issuer.
	o := validate.Options{
		Anchors: validate.Anchors(root.c), Intermediates: []*pkix.Certificate{second.c}, Time: now, Revocation: validate.RequireEndEntity,
		CRLs: []*pkix.CRL{held.sign(second, leaf.c), clear.sign(second, leaf.c), before.sign(root, leaf.c)},
	}
	expect(t, "a delegated signer", leaf.c, o, validate.Valid, validate.RevocationGood)

	// A newer list that is out of date still says the certificate was held
	// again, so a release issued before it does not count.
	again := holdList{this: now.Add(-time.Hour), next: now.Add(-time.Minute), number: 12, reason: &hold}
	o.CRLs = []*pkix.CRL{held.sign(root, leaf.c), clear.sign(root, leaf.c), again.sign(root, leaf.c)}
	expect(t, "held again", leaf.c, o, validate.Invalid, validate.RevocationRevoked)

	// What an OCSP response says is not ended by a list.
	o.CRLs = []*pkix.CRL{clear.sign(root, leaf.c)}
	answer := single(leaf.c, pkix.OCSPRevoked, now.Add(-2*day), now.Add(day))
	answer.RevokedAt, answer.Reason, answer.HasReason = now.Add(-10*day), hold, true
	o.OCSP = []*pkix.OCSPBasicResponse{ocspResponse(&ocsp.ResponseTemplate{Issuer: root.c, Responder: root.c, ProducedAt: now.Add(-2 * day), Responses: []ocsp.SingleResponse{answer}}, root)}
	expect(t, "an OCSP hold", leaf.c, o, validate.Invalid, validate.RevocationRevoked)

	// At a past time, a hold then in force is ended only by a list that had
	// been issued by then.
	past := validate.Options{
		Anchors: validate.Anchors(root.c), Time: now.Add(-5 * day), DataTime: now, PastTime: true, PastTimeAllReasons: true,
		Freshness: validate.FreshnessAny, CRLs: []*pkix.CRL{held.sign(root, leaf.c), clear.sign(root, leaf.c)},
	}
	expect(t, "released after the time asked", leaf.c, past, validate.Invalid, validate.RevocationRevoked)
	early := holdList{this: now.Add(-7 * day), number: 7, reason: &hold}
	released := holdList{this: now.Add(-6 * day), number: 8}
	past.CRLs = []*pkix.CRL{early.sign(root, leaf.c), released.sign(root, leaf.c)}
	expect(t, "released before the time asked", leaf.c, past, validate.Valid, validate.RevocationGood)
}

// Nothing releases a hold that anything newer reports again, even data too old
// to revoke by itself; and a release through removeFromCRL obeys the same rule
// as one by a complete list.
func TestHeldAgain(t *testing.T) {
	root := newRoot()
	leaf := endEntity(root)
	delegated := delegate(root, now.Add(-50*day), now.Add(50*day), noCheck)
	stranger := newRoot()
	hold, remove := pkix.ReasonCertificateHold, pkix.ReasonRemoveFromCRL
	answer := func(by party, this time.Time) *pkix.OCSPBasicResponse {
		s := single(leaf.c, pkix.OCSPRevoked, this, now.Add(-time.Minute))
		s.RevokedAt, s.Reason, s.HasReason = now.Add(-10*day), hold, true
		template := &ocsp.ResponseTemplate{Issuer: root.c, Responder: by.c, ProducedAt: this, Responses: []ocsp.SingleResponse{s}}
		if by.c != root.c {
			template.Certificates = []*pkix.Certificate{by.c}
		}
		return ocspResponse(template, by)
	}

	held := holdList{this: now.Add(-2 * day), number: 10, reason: &hold}.sign(root, leaf.c)
	stale := holdList{this: now.Add(-time.Hour), next: now.Add(-time.Minute), number: 12, reason: &hold}
	again := stale
	again.base = 10
	for how, release := range map[string]holdList{
		"a complete list": {this: now.Add(-day), number: 11},
		"removeFromCRL":   {this: now.Add(-day), number: 11, base: 10, reason: &remove},
	} {
		for _, c := range []struct {
			name   string
			lists  []*pkix.CRL
			ocsp   *pkix.OCSPBasicResponse
			lifted bool
		}{
			{"nothing newer", nil, nil, true},
			{"a stale complete list", []*pkix.CRL{stale.sign(root, leaf.c)}, nil, false},
			{"a stale delta list", []*pkix.CRL{again.sign(root, leaf.c)}, nil, false},
			{"a stale response", nil, answer(root, now.Add(-time.Hour)), false},
			{"a stale delegated response", nil, answer(delegated, now.Add(-time.Hour)), false},
			{"a response issued with the release", nil, answer(root, now.Add(-day)), false},
			{"an older stale response", nil, answer(root, now.Add(-36*time.Hour)), true},
			{"a response nobody entitled signed", nil, answer(stranger, now.Add(-time.Hour)), true},
		} {
			o := validate.Options{Anchors: validate.Anchors(root.c), Time: now, Revocation: validate.RequireAll}
			o.CRLs = append([]*pkix.CRL{held, release.sign(root, leaf.c)}, c.lists...)
			if c.ocsp != nil {
				o.OCSP = []*pkix.OCSPBasicResponse{c.ocsp}
			}
			want, verdict := validate.RevocationRevoked, validate.Invalid
			if c.lifted {
				want, verdict = validate.RevocationGood, validate.Valid
			}
			expect(t, how+", "+c.name, leaf.c, o, verdict, want)
		}
	}

	// With no hold to end, what is stale says nothing.
	o := validate.Options{
		Anchors: validate.Anchors(root.c), Time: now, Revocation: validate.RequireAll,
		CRLs: []*pkix.CRL{clean(root), stale.sign(root, leaf.c)}, OCSP: []*pkix.OCSPBasicResponse{answer(root, now.Add(-time.Hour))},
	}
	expect(t, "no hold to end", leaf.c, o, validate.Valid, validate.RevocationGood)

	// At a past time, a removal issued after it does not end a hold then in
	// force.
	past := validate.Options{
		Anchors: validate.Anchors(root.c), Time: now.Add(-5 * day), DataTime: now, PastTime: true, PastTimeAllReasons: true,
		Freshness: validate.FreshnessAny,
	}
	early := holdList{this: now.Add(-7 * day), number: 7, reason: &hold}.sign(root, leaf.c)
	for _, c := range []struct {
		issued  time.Time
		verdict validate.Verdict
		status  validate.RevocationStatus
	}{
		{now.Add(-day), validate.Invalid, validate.RevocationRevoked},
		{now.Add(-6 * day), validate.Valid, validate.RevocationGood},
	} {
		past.CRLs = []*pkix.CRL{early, holdList{this: c.issued, number: 8, base: 7, reason: &remove}.sign(root, leaf.c)}
		expect(t, "past time, removal issued "+now.Sub(c.issued).String()+" ago", leaf.c, past, c.verdict, c.status)
	}
}
