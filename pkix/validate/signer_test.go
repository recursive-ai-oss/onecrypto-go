package validate_test

import (
	"crypto"
	"crypto/x509"
	"math/big"
	"testing"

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
	expect(t, "allowed", leaf.c, o, validate.Invalid, validate.Revoked)
	o.Policy = refusing(policy.SHA384)
	expect(t, "refused", leaf.c, o, validate.Indeterminate, validate.Unknown)

	// The same name under no certificate of the issuer says nothing.
	evil := stranger(x509.KeyUsageCRLSign)
	other := must(pkix.CreateCRL(&pkix.CRLTemplate{
		ThisUpdate: now.Add(-day / 24), NextUpdate: now.Add(day), Number: big.NewInt(1 << 20),
		Entries: []pkix.RevocationEntry{{SerialNumber: leaf.c.SerialNumber, RevocationDate: now.Add(-day)}},
	}, evil.c, evil.k, &pkix.SignatureOptions{Hash: crypto.SHA384}))
	o.CRLs, o.Intermediates = []*pkix.CRL{clean(root), other}, []*pkix.Certificate{evil.c}
	expect(t, "a stranger's list", leaf.c, o, validate.Valid, validate.Good)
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
	expect(t, "past time", leaf.c, o, validate.Invalid, validate.Revoked)
	o.PastTime, o.Freshness = false, validate.FreshnessSinceTime
	expect(t, "since time", leaf.c, o, validate.Invalid, validate.Revoked)

	// Such a signer shows nothing good unless a past time is asked.
	good := list(signer, now.Add(-day/24), now.Add(day), 0, 0, now)
	o.CRLs, o.Revocation = []*pkix.CRL{good}, validate.RequireNone
	expect(t, "a newer signer's good list", leaf.c, o, validate.Valid, validate.Unknown)
	o.PastTime = true
	expect(t, "the same for a past time", leaf.c, o, validate.Valid, validate.Good)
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
	expect(t, "an older release", leaf.c, o, validate.Invalid, validate.Revoked)

	// The other way: a delta's hold that a later complete list no longer has.
	base = crlNumber + 1
	crlNumber++
	hold := list(root, now.Add(-day/12), now.Add(day), base, pkix.ReasonCertificateHold, now.Add(-day), leaf.c)
	later := list(root, now.Add(-day/24), now.Add(day), 0, 0, now)
	o.CRLs = []*pkix.CRL{later, hold}
	expect(t, "an older hold", leaf.c, o, validate.Valid, validate.Good)
	o.CRLs = []*pkix.CRL{hold}
	expect(t, "the hold alone", leaf.c, o, validate.Invalid, validate.Revoked)
}
