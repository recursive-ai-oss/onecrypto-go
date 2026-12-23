package validate_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"math/big"
	"runtime"
	"strings"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/ocsp"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
)

// party is a certificate and its key.
type party struct {
	c *pkix.Certificate
	k crypto.Signer
}

const day = 24 * time.Hour

var (
	now    = time.Now().Truncate(time.Second)
	serial = int64(100)
)

func must[T any](x T, err error) T {
	if err != nil {
		panic(err)
	}
	return x
}

// issue makes a certificate; a nil parent makes it self-signed.
func issue(name string, parent *party, ca bool, usage x509.KeyUsage, from, to time.Time, more ...pkix.Extension) party {
	k := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	constraints := []byte{0x30, 0}
	if ca {
		constraints = []byte{0x30, 3, 1, 1, 0xff}
	}
	ext := pkix.Extensions{{ID: asn1.ObjectIdentifier{2, 5, 29, 19}, Critical: true, Value: constraints}}
	if usage != 0 {
		ext = append(ext, must(pkix.KeyUsageExtension(usage)))
	}
	serial++
	t := &pkix.CertificateTemplate{
		Subject: must(pkix.ParseNameString("CN=" + name)), PublicKey: must(pkix.NewPublicKeyInfo(k.Public())),
		NotBefore: from, NotAfter: to, SerialNumber: big.NewInt(serial), Extensions: append(ext, more...),
	}
	var by *pkix.Certificate
	var signer crypto.Signer = k
	if parent != nil {
		by, signer = parent.c, parent.k
	}
	return party{must(pkix.CreateCertificate(t, by, signer, nil)), k}
}

func newRoot() party {
	return issue("Root", nil, true, x509.KeyUsageCertSign|x509.KeyUsageCRLSign, now.Add(-100*day), now.Add(100*day))
}

// stranger has the root's name and a key of its own.
func stranger(usage x509.KeyUsage) party {
	return issue("Root", nil, true, usage, now.Add(-day), now.Add(day))
}

func endEntity(by party, more ...pkix.Extension) party {
	return issue("leaf", &by, false, x509.KeyUsageDigitalSignature, now.Add(-50*day), now.Add(50*day), more...)
}

var crlNumber = int64(0)

// list makes a CRL revoking certs, a delta one when base is not zero.
func list(by party, this, next time.Time, base int64, reason pkix.RevocationReason, at time.Time, certs ...*pkix.Certificate) *pkix.CRL {
	crlNumber++
	t := &pkix.CRLTemplate{ThisUpdate: this, NextUpdate: next, Number: big.NewInt(crlNumber)}
	if base != 0 {
		t.BaseNumber = big.NewInt(base)
	}
	for _, c := range certs {
		t.Entries = append(t.Entries, pkix.RevocationEntry{SerialNumber: c.SerialNumber, RevocationDate: at, Reason: reason, HasReason: true})
	}
	return must(pkix.CreateCRL(t, by.c, by.k, nil))
}

func clean(by party) *pkix.CRL { return list(by, now.Add(-2*day), now.Add(5*day), 0, 0, now) }

func revoking(by party, certs ...*pkix.Certificate) *pkix.CRL {
	return list(by, now.Add(-time.Hour), now.Add(5*day), 0, pkix.ReasonKeyCompromise, now.Add(-day), certs...)
}

func expect(t *testing.T, name string, c *pkix.Certificate, o validate.Options, verdict validate.Verdict, status validate.RevocationStatus) *validate.Report {
	t.Helper()
	r, err := validate.Validate(c, &o)
	if r.Verdict != verdict || r.Revocation != status || (err == nil) != (verdict == validate.Valid) {
		t.Errorf("%s: %v, %v, %v; want %v, %v", name, r.Verdict, r.Revocation, err, verdict, status)
	}
	return r
}

func TestUnreadRevocationData(t *testing.T) {
	root := newRoot()
	leaf := endEntity(root)
	good, bad := clean(root), revoking(root, leaf.c)
	evil := stranger(x509.KeyUsageCertSign | x509.KeyUsageCRLSign)
	var junk []*pkix.CRL
	for range 70 {
		junk = append(junk, clean(evil))
	}
	base := validate.Options{Anchors: validate.Anchors(root.c), Time: now}

	// Lists nobody entitled signed do not count against the limit.
	o := base
	o.CRLs = append(append([]*pkix.CRL{}, junk...), bad)
	expect(t, "unsigned lists first", leaf.c, o, validate.Invalid, validate.RevocationRevoked)
	o.CRLs, o.Revocation = append(append([]*pkix.CRL{good}, junk...), bad), validate.RequireAll
	expect(t, "unsigned lists between", leaf.c, o, validate.Invalid, validate.RevocationRevoked)

	// Genuine data beyond a limit leaves the status open, whatever the scope.
	for _, scope := range []validate.Scope{validate.RequireNone, validate.RequireAll} {
		o = base
		o.CRLs, o.Revocation, o.AllowUnknownRevocation = []*pkix.CRL{good, bad}, scope, true
		o.Limits.MaxRevocationData = 1
		r := expect(t, "a list beyond the limit", leaf.c, o, validate.Indeterminate, validate.RevocationUnknown)
		if !r.LimitReached || !errors.Is(r.Err(), onecrypto.ErrLimit) {
			t.Errorf("the limit is not reported: %v", r.Err())
		}
	}
	// The same list twice is one list.
	o = base
	o.CRLs, o.Limits.MaxRevocationData = []*pkix.CRL{good, good}, 1
	expect(t, "a list twice", leaf.c, o, validate.Valid, validate.RevocationGood)

	// A list for other certificates, here CA certificates only, does not
	// count.
	other := must(pkix.CreateCRL(&pkix.CRLTemplate{
		ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(day), Number: big.NewInt(1 << 29),
		Extensions: pkix.Extensions{{ID: asn1.ObjectIdentifier{2, 5, 29, 28}, Critical: true, Value: []byte{0x30, 3, 0x82, 1, 0xff}}},
	}, root.c, root.k, nil))
	o.CRLs = []*pkix.CRL{other, good}
	expect(t, "a list about other certificates", leaf.c, o, validate.Valid, validate.RevocationGood)

	// Every limit on the way to a signature.
	for n := range 4 {
		o = base
		o.CRLs, o.Limits.MaxSignatures = []*pkix.CRL{good, bad}, n+1
		if r, _ := validate.Validate(leaf.c, &o); r.Verdict == validate.Valid || r.Revocation == validate.RevocationGood {
			t.Errorf("MaxSignatures %d: %v, %v", n+1, r.Verdict, r.Revocation)
		}
	}

	// A list that cannot be read.
	strange := &pkix.CRLTemplate{
		ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(day), Number: big.NewInt(1 << 30),
		Extensions: pkix.Extensions{{ID: asn1.ObjectIdentifier{1, 2, 3, 4}, Critical: true, Value: []byte{5, 0}}},
	}
	o = base
	o.CRLs = []*pkix.CRL{good, must(pkix.CreateCRL(strange, root.c, root.k, nil))}
	expect(t, "a list with an unknown critical extension", leaf.c, o, validate.Indeterminate, validate.RevocationUnknown)
	o.CRLs = append(o.CRLs, bad)
	expect(t, "the same with a revocation", leaf.c, o, validate.Invalid, validate.RevocationRevoked)
}

func TestUnreadDelegatedCRL(t *testing.T) {
	root := newRoot()
	leaf := endEntity(root)
	signer := issue("Root", &root, false, x509.KeyUsageCRLSign, now.Add(-day), now.Add(day))
	drev := list(signer, now.Add(-time.Hour), now.Add(day), 0, pkix.ReasonKeyCompromise, now.Add(-day), leaf.c)
	o := validate.Options{Anchors: validate.Anchors(root.c), Time: now, Revocation: validate.RequireNone, CRLs: []*pkix.CRL{drev}, Intermediates: []*pkix.Certificate{signer.c}}
	expect(t, "delegated list", leaf.c, o, validate.Invalid, validate.RevocationRevoked)

	var same []*pkix.Certificate
	for range 70 {
		same = append(same, stranger(x509.KeyUsageCRLSign).c)
	}
	padded := o
	padded.Intermediates = append(same, signer.c)
	padded.CRLs = []*pkix.CRL{clean(root), drev}
	r, _ := validate.Validate(leaf.c, &padded)
	if r.Verdict == validate.Valid || r.Revocation == validate.RevocationGood {
		t.Errorf("signer behind same-named certificates: %v, %v", r.Verdict, r.Revocation)
	}

	o.CRLs = []*pkix.CRL{clean(root), drev}
	o.Limits.MaxSigners = -1
	expect(t, "default signers", leaf.c, o, validate.Invalid, validate.RevocationRevoked)
}

func ocspResponse(t *ocsp.ResponseTemplate, signer party) *pkix.OCSPBasicResponse {
	return must(pkix.ParseOCSPResponse(must(ocsp.CreateResponse(t, signer.k, nil)), nil)).Basic
}

func single(c *pkix.Certificate, status pkix.OCSPCertStatus, this, next time.Time) ocsp.SingleResponse {
	s := ocsp.SingleResponse{Certificate: c}
	s.Status, s.ThisUpdate, s.NextUpdate = status, this, next
	if status == pkix.OCSPRevoked {
		s.RevokedAt = now.Add(-20 * day)
	}
	return s
}

// answer is a response signed by responder about one certificate of issuer.
func answer(issuer, responder party, c *pkix.Certificate, status pkix.OCSPCertStatus, produced, this, next time.Time) *pkix.OCSPBasicResponse {
	return ocspResponse(&ocsp.ResponseTemplate{Issuer: issuer.c, Responder: responder.c, ProducedAt: produced,
		Responses: []ocsp.SingleResponse{single(c, status, this, next)}}, responder)
}

func responder(by party, name string, from, to time.Time, more ...pkix.Extension) party {
	eku := must(pkix.ExtendedKeyUsageExtension([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 9}}))
	return issue(name, &by, false, x509.KeyUsageDigitalSignature, from, to, append(more, eku)...)
}

func TestUnreadOCSP(t *testing.T) {
	root := newRoot()
	leaf := endEntity(root)
	delegate := responder(root, "resp", now.Add(-90*day), now.Add(50*day))
	var padding []*pkix.Certificate
	for range 12 {
		fake := stranger(x509.KeyUsageCertSign)
		padding = append(padding, responder(fake, "resp", now.Add(-day), now.Add(day)).c)
	}
	padded := ocspResponse(&ocsp.ResponseTemplate{Issuer: root.c, Responder: delegate.c, ByName: true, ProducedAt: now,
		Responses:    []ocsp.SingleResponse{single(leaf.c, pkix.OCSPRevoked, now, now.Add(day))},
		Certificates: append(padding, delegate.c)}, delegate)
	o := validate.Options{Anchors: validate.Anchors(root.c), Time: now, OCSP: []*pkix.OCSPBasicResponse{padded}}
	expect(t, "certificates ahead of the responder", leaf.c, o, validate.Invalid, validate.RevocationRevoked)

	var many []ocsp.SingleResponse
	for range 6 {
		many = append(many, single(leaf.c, pkix.OCSPGood, now, now.Add(day)))
	}
	many = append(many, single(leaf.c, pkix.OCSPRevoked, now, now.Add(day)))
	o.OCSP = []*pkix.OCSPBasicResponse{ocspResponse(&ocsp.ResponseTemplate{Issuer: root.c, ProducedAt: now, Responses: many}, root)}
	expect(t, "a revoked answer after good ones", leaf.c, o, validate.Invalid, validate.RevocationRevoked)

	o.OCSP = []*pkix.OCSPBasicResponse{
		answer(root, root, leaf.c, pkix.OCSPGood, now, now, now.Add(day)),
		answer(root, root, leaf.c, pkix.OCSPRevoked, now, now, now.Add(day)),
	}
	o.Limits.MaxRevocationData = 1
	expect(t, "a response beyond the limit", leaf.c, o, validate.Indeterminate, validate.RevocationUnknown)

	// A list handed over with a response is read.
	got, err := validate.CheckOCSP(answer(root, root, leaf.c, pkix.OCSPGood, now, now, now.Add(day)), leaf.c, root.c,
		&validate.Options{Time: now, CRLs: []*pkix.CRL{revoking(root, leaf.c)}})
	if err != nil || got.Status != validate.RevocationRevoked {
		t.Errorf("CheckOCSP with a revoking list: %v, %v", got.Status, err)
	}
}

func TestDeltaRevocationStands(t *testing.T) {
	root := newRoot()
	leaf := endEntity(root)
	full := clean(root)
	number := crlNumber
	stale := list(root, now.Add(-day), now.Add(-time.Hour), number, pkix.ReasonKeyCompromise, now.Add(-day), leaf.c)
	crlNumber += 20
	newer := list(root, now.Add(-time.Hour), now.Add(day), number+5, pkix.ReasonKeyCompromise, now.Add(-day), leaf.c)
	o := validate.Options{Anchors: validate.Anchors(root.c), Time: now, Revocation: validate.RequireAll}
	for name, delta := range map[string]*pkix.CRL{"a delta that is not current": stale, "a delta on a newer base": newer} {
		o.CRLs = []*pkix.CRL{full, delta}
		expect(t, name, leaf.c, o, validate.Invalid, validate.RevocationRevoked)
	}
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

func TestListAfterExpiry(t *testing.T) {
	root := newRoot()
	leaf := issue("leaf", &root, false, x509.KeyUsageDigitalSignature, now.Add(-50*day), now.Add(-day))
	o := validate.Options{Anchors: validate.Anchors(root.c), Time: now.Add(-10 * day), DataTime: now, PastTime: true,
		Revocation: validate.RequireAll, CRLs: []*pkix.CRL{list(root, now.Add(-time.Hour), now.Add(day), 0, 0, now)}}
	expect(t, "a list made after expiry", leaf.c, o, validate.Indeterminate, validate.RevocationUnknown)
	o.CRLs, o.OCSP = nil, []*pkix.OCSPBasicResponse{answer(root, root, leaf.c, pkix.OCSPGood, now, now, now.Add(day))}
	expect(t, "an answer made after expiry", leaf.c, o, validate.Indeterminate, validate.RevocationUnknown)
}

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

func TestNameConstraintWork(t *testing.T) {
	root := newRoot()
	tlv := func(tag byte, b []byte) []byte {
		if n := len(b); n >= 128 {
			return append([]byte{tag, 0x83, byte(n >> 16), byte(n >> 8), byte(n)}, b...)
		}
		return append([]byte{tag, byte(len(b))}, b...)
	}
	var subtrees []byte
	for range 500 {
		subtrees = append(subtrees, tlv(0x30, tlv(0x82, []byte("x.test")))...)
	}
	constraints := pkix.Extension{ID: asn1.ObjectIdentifier{2, 5, 29, 30}, Critical: true, Value: tlv(0x30, tlv(0xa1, subtrees))}
	ca := issue("sub", &root, true, x509.KeyUsageCertSign, now.Add(-day), now.Add(day), constraints)
	name := must(pkix.SubjectAltNameExtension([]pkix.GeneralName{{Kind: pkix.DNSName, Text: strings.Repeat("Abcdefgh.", 100_000) + "com"}}))
	leaf := issue("big", &ca, false, x509.KeyUsageDigitalSignature, now.Add(-day), now.Add(day), name)
	r, _ := validate.Validate(leaf.c, &validate.Options{Anchors: validate.Anchors(root.c), Intermediates: []*pkix.Certificate{ca.c}, Time: now})
	if !r.Failed(validate.RuleLimit) {
		t.Errorf("a long name against many subtrees is not charged by its length: %v", r.Findings)
	}
}

func TestUnsignedListIsNotIndexed(t *testing.T) {
	root := newRoot()
	leaf := endEntity(root)
	var certs []*pkix.Certificate
	for i := range 20_000 {
		certs = append(certs, &pkix.Certificate{SerialNumber: big.NewInt(int64(1_000_000 + i))})
	}
	junk := revoking(stranger(x509.KeyUsageCRLSign), certs...)
	o := &validate.Options{Anchors: validate.Anchors(root.c), Time: now, CRLs: []*pkix.CRL{junk}}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	validate.Validate(leaf.c, o)
	runtime.ReadMemStats(&after)
	if n := after.TotalAlloc - before.TotalAlloc; n > 5<<20 {
		t.Errorf("a list nobody signed cost %d bytes", n)
	}
}

func TestDefiniteFailureSurvivesALimit(t *testing.T) {
	root := newRoot()
	leaf := issue("leaf", &root, false, x509.KeyUsageDigitalSignature, now.Add(-50*day), now.Add(-day))
	o := validate.Options{Anchors: validate.Anchors(root.c), Time: now, CRLs: []*pkix.CRL{clean(root)}}
	o.Limits.MaxSignatures = 1
	r, err := validate.Validate(leaf.c, &o)
	if r.Verdict != validate.Invalid || !r.LimitReached || errors.Is(err, onecrypto.ErrLimit) {
		t.Errorf("an expired certificate: %v, %v, %v", r.Verdict, r.LimitReached, err)
	}
}

func TestAnchorThatIsNotACA(t *testing.T) {
	root := newRoot()
	pinned := endEntity(root)
	child := issue("victim", &pinned, false, x509.KeyUsageDigitalSignature, now.Add(-day), now.Add(day))
	o := validate.Options{Anchors: validate.Anchors(pinned.c), Time: now, Revocation: validate.RequireNone}
	r, _ := validate.Validate(child.c, &o)
	if r.Verdict != validate.Invalid || !r.Failed(validate.RuleBasicConstraints) {
		t.Errorf("a pinned certificate issues: %v, %v", r.Verdict, r.Findings)
	}
	if _, err := validate.Validate(pinned.c, &o); err != nil {
		t.Errorf("the pinned certificate itself: %v", err)
	}
	o.Anchors[0].IssueWithoutCA = true
	if _, err := validate.Validate(child.c, &o); err != nil {
		t.Errorf("when asked for: %v", err)
	}
}
