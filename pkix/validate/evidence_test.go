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

func expect(t *testing.T, name string, c *pkix.Certificate, o validate.Options, verdict validate.Verdict, status validate.Status) *validate.Report {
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
	expect(t, "unsigned lists first", leaf.c, o, validate.Invalid, validate.Revoked)
	o.CRLs, o.Revocation = append(append([]*pkix.CRL{good}, junk...), bad), validate.RequireAll
	expect(t, "unsigned lists between", leaf.c, o, validate.Invalid, validate.Revoked)

	// Genuine data beyond a limit leaves the status open, whatever the scope.
	for _, scope := range []validate.Scope{validate.RequireNone, validate.RequireAll} {
		o = base
		o.CRLs, o.Revocation, o.AllowUnknownRevocation = []*pkix.CRL{good, bad}, scope, true
		o.Limits.MaxRevocationData = 1
		r := expect(t, "a list beyond the limit", leaf.c, o, validate.Indeterminate, validate.Unknown)
		if !r.LimitReached || !errors.Is(r.Err(), onecrypto.ErrLimit) {
			t.Errorf("the limit is not reported: %v", r.Err())
		}
	}
	// The same list twice is one list.
	o = base
	o.CRLs, o.Limits.MaxRevocationData = []*pkix.CRL{good, good}, 1
	expect(t, "a list twice", leaf.c, o, validate.Valid, validate.Good)

	// Every limit on the way to a signature.
	for n := range 4 {
		o = base
		o.CRLs, o.Limits.MaxSignatures = []*pkix.CRL{good, bad}, n+1
		if r, _ := validate.Validate(leaf.c, &o); r.Verdict == validate.Valid || r.Revocation == validate.Good {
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
	expect(t, "a list with an unknown critical extension", leaf.c, o, validate.Indeterminate, validate.Unknown)
	o.CRLs = append(o.CRLs, bad)
	expect(t, "the same with a revocation", leaf.c, o, validate.Invalid, validate.Revoked)
}

func TestUnreadDelegatedCRL(t *testing.T) {
	root := newRoot()
	leaf := endEntity(root)
	signer := issue("Root", &root, false, x509.KeyUsageCRLSign, now.Add(-day), now.Add(day))
	drev := list(signer, now.Add(-time.Hour), now.Add(day), 0, pkix.ReasonKeyCompromise, now.Add(-day), leaf.c)
	o := validate.Options{Anchors: validate.Anchors(root.c), Time: now, CRLs: []*pkix.CRL{drev}, Intermediates: []*pkix.Certificate{signer.c}}
	expect(t, "delegated list", leaf.c, o, validate.Invalid, validate.Revoked)

	var same []*pkix.Certificate
	for range 70 {
		same = append(same, stranger(x509.KeyUsageCRLSign).c)
	}
	padded := o
	padded.Intermediates = append(same, signer.c)
	padded.CRLs = []*pkix.CRL{clean(root), drev}
	r, _ := validate.Validate(leaf.c, &padded)
	if r.Verdict == validate.Valid || r.Revocation == validate.Good {
		t.Errorf("signer behind same-named certificates: %v, %v", r.Verdict, r.Revocation)
	}

	o.CRLs = []*pkix.CRL{clean(root), drev}
	o.Limits.MaxSigners = -1
	expect(t, "default signers", leaf.c, o, validate.Invalid, validate.Revoked)
}

func ocspResponse(t *ocsp.ResponseTemplate, signer party) *pkix.OCSPBasicResponse {
	return must(pkix.ParseOCSPResponse(must(ocsp.CreateResponse(t, signer.k, nil)))).Basic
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
	expect(t, "certificates ahead of the responder", leaf.c, o, validate.Invalid, validate.Revoked)

	var many []ocsp.SingleResponse
	for range 6 {
		many = append(many, single(leaf.c, pkix.OCSPGood, now, now.Add(day)))
	}
	many = append(many, single(leaf.c, pkix.OCSPRevoked, now, now.Add(day)))
	o.OCSP = []*pkix.OCSPBasicResponse{ocspResponse(&ocsp.ResponseTemplate{Issuer: root.c, ProducedAt: now, Responses: many}, root)}
	expect(t, "a revoked answer after good ones", leaf.c, o, validate.Invalid, validate.Revoked)

	o.OCSP = []*pkix.OCSPBasicResponse{
		answer(root, root, leaf.c, pkix.OCSPGood, now, now, now.Add(day)),
		answer(root, root, leaf.c, pkix.OCSPRevoked, now, now, now.Add(day)),
	}
	o.Limits.MaxRevocationData = 1
	expect(t, "a response beyond the limit", leaf.c, o, validate.Indeterminate, validate.Unknown)

	// A list handed over with a response is read.
	got, err := validate.CheckOCSP(answer(root, root, leaf.c, pkix.OCSPGood, now, now, now.Add(day)), leaf.c, root.c,
		&validate.Options{Time: now, CRLs: []*pkix.CRL{revoking(root, leaf.c)}})
	if err != nil || got.Status != validate.Revoked {
		t.Errorf("CheckOCSP with a revoking list: %v, %v", got.Status, err)
	}
}
