package validate_test

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"math/big"
	"runtime"
	"slices"
	"strconv"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
)

// Of two paths that both fail, the one on which the target is revoked is
// reported, though the other has less to say against it.
func TestRevokedOnOneOfTwoFailingPaths(t *testing.T) {
	root := newRoot()
	otherRoot := issue("Root 2", nil, true, x509.KeyUsageCertSign|x509.KeyUsageCRLSign, now.Add(-100*day), now.Add(100*day))
	// One authority key, certified under both roots. A key of its own signs
	// the lists, certified under the second root only, so only the path to
	// that root can read them.
	first := issue("CA", &root, true, x509.KeyUsageCertSign, now.Add(-90*day), now.Add(90*day))
	second := reissue(first, otherRoot, x509.KeyUsageCertSign)
	lists := issue("CA", &otherRoot, false, x509.KeyUsageCRLSign, now.Add(-80*day), now.Add(80*day))
	leaf := issue("leaf", &first, false, x509.KeyUsageDigitalSignature, now.Add(-50*day), now.Add(-day))
	r := expect(t, "revoked on one path", leaf.c, validate.Options{
		Anchors:       validate.Anchors(root.c, otherRoot.c),
		Intermediates: []*pkix.Certificate{first.c, second.c, lists.c},
		CRLs:          []*pkix.CRL{revoking(lists, leaf.c)},
		Revocation:    validate.RequireNone,
	}, validate.Invalid, validate.RevocationRevoked)
	if !r.Failed(validate.RuleValidity) {
		t.Error("the other fault:", r.Findings)
	}
}

// A valid path that cannot read the data must not hide what another shows
// about the target.
func TestRevokedOnAnotherPath(t *testing.T) {
	p := newTwoAnchors()
	revoked := revoking(p.lists, p.leaf.c)
	for name, set := range map[string]func(*validate.Options){
		"unknown allowed": func(o *validate.Options) { o.AllowUnknownRevocation = true },
		"none required":   func(o *validate.Options) { o.Revocation = validate.RequireNone },
		"end entity": func(o *validate.Options) {
			o.Revocation, o.AllowUnknownRevocation = validate.RequireEndEntity, true
		},
		"embedded": func(o *validate.Options) {
			o.Revocation, o.EmbeddedCRLs, o.CRLs = validate.RequireNone, o.CRLs, nil
		},
	} {
		for _, reversed := range []bool{false, true} {
			o := p.options(revoked)
			if reversed {
				slices.Reverse(o.Intermediates)
				slices.Reverse(o.Anchors)
			}
			set(&o)
			r := expect(t, name, p.leaf.c, o, validate.Invalid, validate.RevocationRevoked)
			if len(r.Chain) != 3 || r.Chain[2].Certificate != p.other.c || r.ChainVerdict != validate.Valid {
				t.Error(name, "the path that shows it:", r.Findings)
			}
			// Without data the first path stands.
			o.CRLs, o.EmbeddedCRLs = nil, nil
			expect(t, name+", no data", p.leaf.c, o, validate.Valid, validate.RevocationUnknown)
		}
	}
	// Another path that shows the target unrevoked settles it.
	o := p.options(clean(p.lists), clean(p.other))
	o.Revocation = validate.RequireNone
	expect(t, "good on another path", p.leaf.c, o, validate.Valid, validate.RevocationGood)

	// A limit that stops the search leaves the status open, which is not the
	// same as having no data.
	for _, scope := range []validate.Scope{validate.RequireNone, validate.RequireAll} {
		o = p.options(revoked)
		o.Revocation, o.AllowUnknownRevocation, o.Limits.MaxPaths = scope, true, 1
		r := expect(t, "one path allowed", p.leaf.c, o, validate.Indeterminate, validate.RevocationUnknown)
		if !r.LimitReached || !errors.Is(r.Err(), validate.ErrRevocationUnknown) || r.ChainVerdict != validate.Valid {
			t.Error("the limit:", r.LimitReached, r.Findings, r.Err())
		}
		// Without data, or with one anchor, there is nothing to search for.
		o.CRLs = nil
		expect(t, "one path allowed, no data", p.leaf.c, o, validate.Valid, validate.RevocationUnknown)
		o.CRLs, o.Anchors = []*pkix.CRL{revoked}, validate.Anchors(p.root.c)
		expect(t, "one path allowed, one anchor", p.leaf.c, o, validate.Valid, validate.RevocationUnknown)
	}
}

// Data about the target that could not be read on the path to another anchor
// is not the same as no data.
func TestUnreadOnAnotherPath(t *testing.T) {
	p := newTwoAnchors()
	strange := must(pkix.CreateCRL(&pkix.CRLTemplate{
		ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(day), Number: big.NewInt(1 << 30),
		Extensions: pkix.Extensions{{ID: []int{1, 2, 3, 4}, Critical: true, Value: []byte{5, 0}}},
	}, p.lists.c, p.lists.k, nil))
	for _, scope := range []validate.Scope{validate.RequireNone, validate.RequireAll} {
		for _, reversed := range []bool{false, true} {
			o := p.options(strange)
			o.Revocation, o.AllowUnknownRevocation = scope, true
			if reversed {
				slices.Reverse(o.Anchors)
			}
			r := expect(t, "unread elsewhere", p.leaf.c, o, validate.Indeterminate, validate.RevocationUnknown)
			if !errors.Is(r.Err(), validate.ErrRevocationUnknown) || len(r.Chain) == 0 || r.Chain[0].Revocation.Unread == "" || r.LimitReached {
				t.Error(r.Findings, r.Err())
			}
			// A revocation still beats it.
			o.CRLs = append(o.CRLs, revoking(p.lists, p.leaf.c))
			expect(t, "unread and revoked", p.leaf.c, o, validate.Invalid, validate.RevocationRevoked)
		}
	}
}

// The shortest path to an anchor may be broken and a longer one hold.
func TestGoodOnALongerPath(t *testing.T) {
	p := newTwoAnchors()
	mid := issue("Mid", &p.other, true, x509.KeyUsageCertSign|x509.KeyUsageCRLSign, now.Add(-90*day), now.Add(90*day))
	expired := issue("CA", &p.other, true, x509.KeyUsageCertSign, now.Add(-90*day), now.Add(-day))
	expired = party{must(pkix.CreateCertificate(&pkix.CertificateTemplate{
		Subject: p.first.c.Subject, PublicKey: p.first.c.PublicKey, SerialNumber: big.NewInt(1 << 41),
		NotBefore: now.Add(-90 * day), NotAfter: now.Add(-day), Extensions: expired.c.Extensions,
	}, p.other.c, p.other.k, nil)), p.first.k}
	longer := reissue(p.first, mid, x509.KeyUsageCertSign)
	o := p.options(clean(p.lists), clean(p.other), clean(mid))
	o.Intermediates = []*pkix.Certificate{p.first.c, expired.c, longer.c, mid.c, p.lists.c}
	o.Revocation = validate.RequireNone
	r := expect(t, "a longer path", p.leaf.c, o, validate.Valid, validate.RevocationGood)
	if len(r.Chain) != 4 {
		t.Error("path:", len(r.Chain), r.Findings)
	}
}

// An authority revoked on one path does not spoil a path without that
// certificate.
func TestRevokedAuthorityOnOneOfTwoPaths(t *testing.T) {
	p := newTwoAnchors()
	for _, revoked := range []party{p.first, p.second} {
		by, want := p.root, p.other
		if revoked.c == p.second.c {
			by, want = p.other, p.root
		}
		o := p.options(revoking(by, revoked.c))
		o.Revocation = validate.RequireNone
		r, err := validate.Validate(p.leaf.c, &o)
		if err != nil || r.Chain[len(r.Chain)-1].Certificate != want.c {
			t.Error(by.c.Subject, r.Findings, err)
		}
	}
}

// The search for a path that settles a status walks each certificate once,
// however many paths cross-certificates make.
func TestSettlingWorkIsBounded(t *testing.T) {
	p := newTwoAnchors()
	const levels, width = 5, 8
	// An authority at each level, each certified width times by the one
	// above: 8^5 paths to the first root alone.
	var pool []*pkix.Certificate
	top := issue("Level 5", &p.root, true, x509.KeyUsageCertSign, now.Add(-90*day), now.Add(90*day))
	pool = append(pool, top.c, reissue(top, p.other, x509.KeyUsageCertSign).c)
	below := top
	for level := levels - 1; level >= 0; level-- {
		ca := issue("Level "+strconv.Itoa(level), &below, true, x509.KeyUsageCertSign, now.Add(-80*day), now.Add(80*day))
		pool = append(pool, ca.c)
		for range width - 1 {
			pool = append(pool, reissue(ca, below, x509.KeyUsageCertSign).c)
		}
		below = ca
	}
	leaf := endEntity(below)
	signer := issue("Level 0", &p.other, false, x509.KeyUsageCRLSign, now.Add(-80*day), now.Add(80*day))
	for _, revoked := range []bool{false, true} {
		list := clean(stranger(x509.KeyUsageCRLSign))
		verdict, status := validate.Valid, validate.RevocationUnknown
		if revoked {
			list, verdict, status = revoking(signer, leaf.c), validate.Invalid, validate.RevocationRevoked
		}
		o := p.options(list)
		o.Intermediates = append(slices.Clone(pool), signer.c)
		o.Revocation = validate.RequireNone
		// One step for each certificate, and the few of the first path; one
		// path for each anchor, and those of the list signer.
		o.Limits.MaxSearchSteps, o.Limits.MaxPaths = len(pool)+16, 4
		r := expect(t, "cross-certificates", leaf.c, o, verdict, status)
		if r.LimitReached {
			t.Error(revoked, "a limit was reached")
		}
	}
}

// A current status that shows the target unrevoked, such as an older list or
// response that a message carries, must not hide a revocation that only the
// path to another anchor can read.
func TestGoodDoesNotHideRevocationElsewhere(t *testing.T) {
	p := newSigningAnchors()
	revoked := revoking(p.lists, p.leaf.c)
	cas := []*pkix.CRL{clean(p.root), clean(p.other)}
	response := answer(p.first, p.first, p.leaf.c, pkix.OCSPGood, now.Add(-time.Hour), now.Add(-time.Hour), now.Add(day))
	for name, good := range map[string]validate.Options{
		"list":     {EmbeddedCRLs: append([]*pkix.CRL{clean(p.first)}, cas...)},
		"response": {EmbeddedCRLs: cas, EmbeddedOCSP: []*pkix.OCSPBasicResponse{response}},
	} {
		for _, scope := range []validate.Scope{validate.RequireAll, validate.RequireEndEntity, validate.RequireNone} {
			for _, reversed := range []bool{false, true} {
				o := p.options()
				o.EmbeddedCRLs, o.EmbeddedOCSP, o.Revocation = good.EmbeddedCRLs, good.EmbeddedOCSP, scope
				if reversed {
					slices.Reverse(o.Intermediates)
					slices.Reverse(o.Anchors)
				}
				expect(t, name+", nothing revoked", p.leaf.c, o, validate.Valid, validate.RevocationGood)
				o.CRLs = []*pkix.CRL{revoked}
				expect(t, name+", revoked elsewhere", p.leaf.c, o, validate.Invalid, validate.RevocationRevoked)
				// A limit that keeps the search from the revocation leaves
				// the status open.
				o.Limits.MaxPaths = 1
				r := expect(t, name+", search cut", p.leaf.c, o, validate.Indeterminate, validate.RevocationUnknown)
				if !r.LimitReached || !errors.Is(r.Err(), validate.ErrRevocationUnknown) {
					t.Error(name, r.LimitReached, r.Findings, r.Err())
				}
				o.CRLs = nil
				expect(t, name+", nothing to search for", p.leaf.c, o, validate.Valid, validate.RevocationGood)
			}
		}
	}
}

// A path that is not valid and shows the target unrevoked says nothing for the
// valid one: data not read, or a search cut by a limit, still holds the status.
func TestGoodOnAFailingPathSettlesNothing(t *testing.T) {
	p := newTwoAnchors()
	// The only certificate under the second root has expired.
	expired := must(pkix.CreateCertificate(&pkix.CertificateTemplate{
		Subject: p.first.c.Subject, PublicKey: p.first.c.PublicKey, SerialNumber: big.NewInt(1 << 29),
		NotBefore: now.Add(-80 * day), NotAfter: now.Add(-day), Extensions: p.first.c.Extensions,
	}, p.other.c, p.other.k, nil))
	o := p.options(clean(p.lists))
	o.Intermediates = []*pkix.Certificate{p.first.c, expired, p.lists.c}
	o.Revocation, o.AllowUnknownRevocation = validate.RequireNone, true
	expect(t, "complete search", p.leaf.c, o, validate.Valid, validate.RevocationUnknown)
	o.Limits.MaxPaths = 3
	r := expect(t, "search cut", p.leaf.c, o, validate.Indeterminate, validate.RevocationUnknown)
	if !r.LimitReached || !errors.Is(r.Err(), validate.ErrRevocationUnknown) {
		t.Error(r.LimitReached, r.Findings, r.Err())
	}

	// A third root with an expired certificate of the authority, under which
	// a list is read, and data that only the path to the second can try.
	third := issue("Root 3", nil, true, x509.KeyUsageCertSign|x509.KeyUsageCRLSign, now.Add(-100*day), now.Add(100*day))
	short := must(pkix.CreateCertificate(&pkix.CertificateTemplate{
		Subject: p.first.c.Subject, PublicKey: p.first.c.PublicKey, SerialNumber: big.NewInt(1 << 28),
		NotBefore: now.Add(-80 * day), NotAfter: now.Add(-day), Extensions: p.first.c.Extensions,
	}, third.c, third.k, nil))
	lists := issue("CA", &third, false, x509.KeyUsageCRLSign, now.Add(-80*day), now.Add(80*day))
	strange := must(pkix.CreateCRL(&pkix.CRLTemplate{
		ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(day), Number: big.NewInt(1 << 30),
		Extensions: pkix.Extensions{{ID: []int{1, 2, 3, 4}, Critical: true, Value: []byte{5, 0}}},
	}, p.lists.c, p.lists.k, nil))
	o = p.options(strange, clean(lists))
	o.Anchors = append(o.Anchors, validate.Anchors(third.c)...)
	o.Intermediates = append(o.Intermediates, short, lists.c)
	o.Revocation, o.AllowUnknownRevocation = validate.RequireNone, true
	r = expect(t, "unread elsewhere", p.leaf.c, o, validate.Indeterminate, validate.RevocationUnknown)
	if len(r.Chain) == 0 || r.Chain[0].Revocation.Unread == "" || r.LimitReached {
		t.Error(r.Findings, r.Err())
	}
}

// Data that says the target is revoked and is not read on the path that could
// read it holds a good status that another path shows.
func TestUnreadClaimHoldsGood(t *testing.T) {
	p := newSigningAnchors()
	critical := must(pkix.CreateCRL(&pkix.CRLTemplate{
		ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(day), Number: big.NewInt(1 << 30),
		Entries: []pkix.RevocationEntry{{SerialNumber: p.leaf.c.SerialNumber, RevocationDate: now.Add(-day),
			Reason: pkix.ReasonKeyCompromise, HasReason: true}},
		Extensions: pkix.Extensions{{ID: []int{1, 2, 3, 4}, Critical: true, Value: []byte{5, 0}}},
	}, p.lists.c, p.lists.k, nil))
	for _, scope := range []validate.Scope{validate.RequireAll, validate.RequireNone} {
		for _, reversed := range []bool{false, true} {
			o := p.options(critical)
			o.EmbeddedCRLs = []*pkix.CRL{clean(p.first), clean(p.root), clean(p.other)}
			o.Revocation, o.AllowUnknownRevocation = scope, true
			if reversed {
				slices.Reverse(o.Anchors)
			}
			r := expect(t, "claim not read", p.leaf.c, o, validate.Indeterminate, validate.RevocationUnknown)
			if !errors.Is(r.Err(), validate.ErrRevocationUnknown) || len(r.Chain) == 0 || r.Chain[0].Revocation.Unread == "" {
				t.Error(r.Findings, r.Err())
			}
		}
	}
}

// An OCSP "revoked" from a delegate that is itself revoked under one anchor is
// read on the path to the other.
func TestRevokedResponseReadOnOnePath(t *testing.T) {
	p := newSigningAnchors()
	under := issue("CA", &p.root, false, x509.KeyUsageCRLSign, now.Add(-80*day), now.Add(80*day))
	delegated := responder(p.first, "delegate", now.Add(-40*day), now.Add(40*day))
	since := now.Add(-time.Hour)
	for _, reversed := range []bool{false, true} {
		o := p.options(revoking(under, delegated.c))
		o.Intermediates = append(o.Intermediates, under.c)
		o.OCSP = []*pkix.OCSPBasicResponse{answer(p.first, delegated, p.leaf.c, pkix.OCSPRevoked, since, since, now.Add(day))}
		o.EmbeddedOCSP = []*pkix.OCSPBasicResponse{answer(p.first, p.first, p.leaf.c, pkix.OCSPGood, since, since, now.Add(day))}
		o.EmbeddedCRLs = []*pkix.CRL{clean(p.root), clean(p.other)}
		o.Revocation = validate.RequireEndEntity
		if reversed {
			slices.Reverse(o.Anchors)
		}
		expect(t, "response read on one path", p.leaf.c, o, validate.Invalid, validate.RevocationRevoked)
	}
}

// Looking for a claim in a list that nobody signed does not index it.
func TestUnsignedListIsNotIndexedForAClaim(t *testing.T) {
	p := newSigningAnchors()
	var certs []*pkix.Certificate
	for i := range 20_000 {
		certs = append(certs, &pkix.Certificate{SerialNumber: big.NewInt(int64(1_000_000 + i))})
	}
	forger := issue("CA", nil, true, x509.KeyUsageCRLSign, now.Add(-day), now.Add(day))
	for name, listed := range map[string][]*pkix.Certificate{"silent": certs, "claiming": append(certs, p.leaf.c)} {
		o := p.options(clean(p.first), clean(p.root), clean(p.other))
		o.EmbeddedCRLs = []*pkix.CRL{revoking(forger, listed...)}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		expect(t, name, p.leaf.c, o, validate.Valid, validate.RevocationGood)
		runtime.ReadMemStats(&after)
		if n := after.TotalAlloc - before.TotalAlloc; n > 5<<20 {
			t.Errorf("%s: a list nobody signed cost %d bytes", name, n)
		}
	}
}

// A list the caller parsed with duplicate extensions kept is read by the first
// of them, also when looking for what it claims.
func TestClaimWithADuplicateExtension(t *testing.T) {
	p := newSigningAnchors()
	reason := func(code byte) pkix.Extension {
		return pkix.Extension{ID: []int{2, 5, 29, 21}, Value: []byte{0x0a, 1, code}}
	}
	made := must(pkix.CreateCRL(&pkix.CRLTemplate{
		ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(day), Number: big.NewInt(1 << 30),
		Entries: []pkix.RevocationEntry{{SerialNumber: p.leaf.c.SerialNumber, RevocationDate: now.Add(-day),
			Extensions: pkix.Extensions{reason(1), {ID: []int{2, 5, 29, 99}, Value: reason(8).Value}}}},
	}, p.lists.c, p.lists.k, nil))
	// The builder refuses a duplicate: rename the second and sign again.
	var list struct {
		TBS, Algorithm asn1.RawValue
		Signature      asn1.BitString
	}
	must(asn1.Unmarshal(made.Raw, &list))
	tbs := bytes.Replace(list.TBS.FullBytes, []byte{6, 3, 0x55, 0x1d, 99}, []byte{6, 3, 0x55, 0x1d, 21}, 1)
	digest := sha256.Sum256(tbs)
	signature := must(p.lists.k.Sign(rand.Reader, digest[:], crypto.SHA256))
	list.TBS = asn1.RawValue{FullBytes: tbs}
	list.Signature = asn1.BitString{Bytes: signature, BitLength: 8 * len(signature)}
	o := p.options(must(pkix.ParseCRL(must(asn1.Marshal(list)), &pkix.ParseOptions{KeepDuplicateExtensions: true})))
	o.EmbeddedCRLs = []*pkix.CRL{clean(p.first), clean(p.root), clean(p.other)}
	expect(t, "revoked elsewhere", p.leaf.c, o, validate.Invalid, validate.RevocationRevoked)
}

// twoAnchors is an authority certified under two roots, whose list signer is
// certified under one of them only: a list it signs can be read on the path to
// that root and not on the other.
type twoAnchors struct {
	root, other, first, second, lists, leaf party
}

func newTwoAnchors() twoAnchors {
	var p twoAnchors
	p.root = newRoot()
	p.other = issue("Root 2", nil, true, x509.KeyUsageCertSign|x509.KeyUsageCRLSign, now.Add(-100*day), now.Add(100*day))
	// Valid longer than the other certificate, so that it is tried first.
	p.first = issue("CA", &p.root, true, x509.KeyUsageCertSign, now.Add(-90*day), now.Add(90*day))
	p.second = reissue(p.first, p.other, x509.KeyUsageCertSign)
	p.lists = issue("CA", &p.other, false, x509.KeyUsageCRLSign, now.Add(-80*day), now.Add(80*day))
	p.leaf = issue("leaf", &p.first, false, x509.KeyUsageDigitalSignature, now.Add(-50*day), now.Add(50*day))
	return p
}

// newSigningAnchors is newTwoAnchors with an authority that signs lists of its
// own as well.
func newSigningAnchors() twoAnchors {
	p := newTwoAnchors()
	p.first = issue("CA", &p.root, true, x509.KeyUsageCertSign|x509.KeyUsageCRLSign, now.Add(-90*day), now.Add(90*day))
	p.second = reissue(p.first, p.other, x509.KeyUsageCertSign|x509.KeyUsageCRLSign)
	p.leaf = issue("leaf", &p.first, false, x509.KeyUsageDigitalSignature, now.Add(-50*day), now.Add(50*day))
	return p
}

// reissue certifies the name and key of a under another authority.
func reissue(a, by party, usage x509.KeyUsage) party {
	constraints := pkix.Extension{ID: []int{2, 5, 29, 19}, Critical: true, Value: []byte{0x30, 3, 1, 1, 0xff}}
	serial++
	c := must(pkix.CreateCertificate(&pkix.CertificateTemplate{
		Subject: a.c.Subject, PublicKey: a.c.PublicKey, SerialNumber: big.NewInt(serial),
		NotBefore: now.Add(-80 * day), NotAfter: now.Add(80 * day),
		Extensions: pkix.Extensions{constraints, must(pkix.KeyUsageExtension(usage))},
	}, by.c, by.k, nil))
	return party{c, a.k}
}

func (p twoAnchors) options(crls ...*pkix.CRL) validate.Options {
	return validate.Options{
		Anchors:       validate.Anchors(p.root.c, p.other.c),
		Intermediates: []*pkix.Certificate{p.first.c, p.second.c, p.lists.c},
		CRLs:          crls,
	}
}
