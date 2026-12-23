package validate_test

import (
	"crypto/x509"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
)

func TestListAfterExpiry(t *testing.T) {
	root := newRoot()
	leaf := issue("leaf", &root, false, x509.KeyUsageDigitalSignature, now.Add(-50*day), now.Add(-day))
	o := validate.Options{Anchors: validate.Anchors(root.c), Time: now.Add(-10 * day), DataTime: now, PastTime: true,
		Revocation: validate.RequireAll, CRLs: []*pkix.CRL{list(root, now.Add(-time.Hour), now.Add(day), 0, 0, now)}}
	expect(t, "a list made after expiry", leaf.c, o, validate.Indeterminate, validate.RevocationUnknown)
	o.CRLs, o.OCSP = nil, []*pkix.OCSPBasicResponse{answer(root, root, leaf.c, pkix.OCSPGood, now, now, now.Add(day))}
	expect(t, "an answer made after expiry", leaf.c, o, validate.Indeterminate, validate.RevocationUnknown)
}

func TestExpiredResponder(t *testing.T) {
	root := newRoot()
	leaf := endEntity(root)
	old := responder(root, "old", now.Add(-90*day), now.Add(-30*day))
	for _, freshness := range []validate.Freshness{validate.FreshnessCurrent, validate.FreshnessSinceTime, validate.FreshnessAny} {
		for name, times := range map[string][2]time.Time{
			"producedAt backdated": {now.Add(-40 * day), now.Add(-time.Minute)},
			"both backdated":       {now.Add(-40 * day), now.Add(-40 * day)},
		} {
			o := validate.Options{Anchors: validate.Anchors(root.c), Time: now, Revocation: validate.RequireAll, Freshness: freshness,
				OCSP: []*pkix.OCSPBasicResponse{answer(root, old, leaf.c, pkix.OCSPGood, times[0], times[1], now.Add(3650*day))}}
			// Data of any age says what the responder said while it was valid.
			if freshness == validate.FreshnessAny && name == "both backdated" {
				continue
			}
			if r, _ := validate.Validate(leaf.c, &o); r.Revocation != validate.RevocationUnknown || r.Verdict == validate.Valid {
				t.Errorf("%s, freshness %d: %v, %v", name, freshness, r.Verdict, r.Revocation)
			}
		}
	}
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
