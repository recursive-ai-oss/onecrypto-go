package validate_test

import (
	"testing"

	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
)

func TestHoldAtPastTime(t *testing.T) {
	root := newRoot()
	leaf := endEntity(root)
	hold := pkix.ReasonCertificateHold
	held := holdList{this: now.Add(-2 * day), number: 10, reason: &hold}
	clear := holdList{this: now.Add(-day), number: 11}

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
