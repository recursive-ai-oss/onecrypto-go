package validate_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"math/big"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/ocsp"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
	"recursiveai.org/go/onecrypto/policy"
)

// A certificate that is itself trusted is revoked by data that was supplied
// and could not be checked for want of signature checks.
func TestAnchorTargetWithoutBudget(t *testing.T) {
	root := newRoot()
	other, pinned := endEntity(root), endEntity(root)
	o := validate.Options{Anchors: validate.Anchors(root.c, pinned.c), Time: now, Revocation: validate.RequireAll,
		CRLs: []*pkix.CRL{revoking(root, pinned.c)}, Budget: validate.NewBudget(1, 0)}
	// Another signer of the same message is validated first.
	validate.Validate(other.c, &o)
	r := expect(t, "spent budget", pinned.c, o, validate.Indeterminate, validate.RevocationUnknown)
	if !r.LimitReached {
		t.Error("the limit is not reported")
	}
}

// So is one whose issuer's certificate was not supplied.
func TestAnchorTargetWithoutIssuer(t *testing.T) {
	root := newRoot()
	pinned := endEntity(root)
	o := validate.Options{Anchors: validate.Anchors(pinned.c), Time: now, Revocation: validate.RequireAll}
	o.CRLs = []*pkix.CRL{clean(root)}
	expect(t, "a list without it", pinned.c, o, validate.Valid, validate.RevocationUnknown)
	o.CRLs = []*pkix.CRL{revoking(root, pinned.c)}
	expect(t, "a list with it", pinned.c, o, validate.Indeterminate, validate.RevocationUnknown)
	o.CRLs, o.EmbeddedCRLs = nil, o.CRLs
	expect(t, "an embedded list", pinned.c, o, validate.Indeterminate, validate.RevocationUnknown)
	o.EmbeddedCRLs = nil
	o.OCSP = []*pkix.OCSPBasicResponse{answer(root, root, pinned.c, pkix.OCSPRevoked, now, now, now.Add(day))}
	expect(t, "a response", pinned.c, o, validate.Indeterminate, validate.RevocationUnknown)
	o.OCSP = []*pkix.OCSPBasicResponse{answer(root, root, endEntity(root).c, pkix.OCSPRevoked, now, now, now.Add(day))}
	expect(t, "a response about another", pinned.c, o, validate.Valid, validate.RevocationUnknown)
	// A revocation no key can read leaves the status open, whoever wrote
	// it, even with the issuer's key at hand.
	o.OCSP, o.CRLs = nil, []*pkix.CRL{revoking(stranger(x509.KeyUsageCRLSign), pinned.c)}
	o.Intermediates = []*pkix.Certificate{root.c}
	expect(t, "a stranger's list beside the issuer", pinned.c, o, validate.Indeterminate, validate.RevocationUnknown)
}

// A list of an indirect issuer that revokes, signed with a refused algorithm,
// is not set aside, whether an authority higher up the path certified the
// issuer or one beside it.
func TestRefusedIndirectRevocation(t *testing.T) {
	root := newRoot()
	ca := func(name string, by party) party {
		return issue(name, &by, true, x509.KeyUsageCertSign|x509.KeyUsageCRLSign, now.Add(-90*day), now.Add(90*day))
	}
	mid := ca("Mid", root)
	sub := ca("Sub", mid)
	aside := ca("Aside", root)
	for _, by := range []party{mid, aside} {
		// A P-384 key signs with SHA-384, which the policy below refuses.
		k := must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
		signer := party{must(pkix.CreateCertificate(&pkix.CertificateTemplate{
			Subject: must(pkix.ParseNameString("CN=CRL Issuer")), PublicKey: must(pkix.NewPublicKeyInfo(k.Public())),
			NotBefore: now.Add(-70 * day), NotAfter: now.Add(70 * day), SerialNumber: big.NewInt(1 << 40),
			Extensions: pkix.Extensions{must(pkix.KeyUsageExtension(x509.KeyUsageCRLSign))},
		}, by.c, by.k, nil)), k}
		point := must(pkix.CRLDistributionPointsExtension([]pkix.DistributionPoint{{CRLIssuer: []pkix.GeneralName{{Kind: pkix.DirectoryName, Directory: signer.c.Subject}}}}))
		leaf := endEntity(sub, point)
		entryIssuer := must(pkix.CertificateIssuerExtension([]pkix.GeneralName{{Kind: pkix.DirectoryName, Directory: sub.c.Subject}}))
		entryIssuer.Critical = true
		indirect := must(pkix.CreateCRL(&pkix.CRLTemplate{ThisUpdate: now.Add(-day), NextUpdate: now.Add(day), Number: big.NewInt(1 << 30),
			Scope:   &pkix.IssuingDistributionPoint{Indirect: true},
			Entries: []pkix.RevocationEntry{{SerialNumber: leaf.c.SerialNumber, RevocationDate: now.Add(-day), Reason: pkix.ReasonKeyCompromise, HasReason: true, Extensions: pkix.Extensions{entryIssuer}}},
		}, signer.c, signer.k, nil))
		o := validate.Options{Anchors: validate.Anchors(root.c), Time: now, Revocation: validate.RequireAll,
			Intermediates: []*pkix.Certificate{mid.c, sub.c, aside.c, signer.c},
			CRLs:          []*pkix.CRL{clean(root), clean(mid), clean(sub), clean(aside), indirect}}
		name := by.c.Subject.String()
		expect(t, name+" control", leaf.c, o, validate.Invalid, validate.RevocationRevoked)
		o.Policy = refusing(policy.SHA384)
		expect(t, name+" supplied", leaf.c, o, validate.Indeterminate, validate.RevocationUnknown)
		o.CRLs, o.EmbeddedCRLs = o.CRLs[:4], o.CRLs[4:]
		expect(t, name+" embedded", leaf.c, o, validate.Indeterminate, validate.RevocationUnknown)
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

// crowd is a genuine response repeated, and certificates that pass for its
// responder by name, with a long issuer name that is not the authority's.
func crowd(responses, fakes int) (party, validate.Options) {
	root := newRoot()
	leaf := endEntity(root)
	resp := responder(root, "resp", now.Add(-90*day), now.Add(50*day), noCheck)
	other := issue("elsewhere"+strings.Repeat("x", 4000), nil, true, x509.KeyUsageCertSign, now.Add(-day), now.Add(day))
	eku := must(pkix.ExtendedKeyUsageExtension([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 9}}))
	o := validate.Options{Anchors: validate.Anchors(root.c), Time: now, Revocation: validate.RequireAll}
	for range fakes {
		o.Intermediates = append(o.Intermediates, issue("resp", &other, false, x509.KeyUsageDigitalSignature, now.Add(-day), now.Add(day), eku).c)
	}
	o.Intermediates = append(o.Intermediates, resp.c)
	for i := range responses {
		o.OCSP = append(o.OCSP, ocspResponse(&ocsp.ResponseTemplate{Issuer: root.c, Responder: resp.c, ByName: true, Certificates: []*pkix.Certificate{},
			ProducedAt: now, Responses: []ocsp.SingleResponse{single(leaf.c, pkix.OCSPGood, now.Add(-time.Duration(i)*time.Second), now.Add(day))}}, resp))
	}
	return leaf, o
}

// A name is read once, however many responses and certificates it is matched
// in.
func TestResponderNamesReadOnce(t *testing.T) {
	leaf, o := crowd(60, 60)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	expect(t, "crowded", leaf.c, o, validate.Valid, validate.RevocationGood)
	runtime.ReadMemStats(&after)
	// Reading the long name for each of the 3600 pairs takes over 30 MB.
	if n := after.TotalAlloc - before.TotalAlloc; n > 12<<20 {
		t.Errorf("%d octets allocated", n)
	}
}

// Every pair of a response and a certificate counts against the limits.
func TestResponderPairsBounded(t *testing.T) {
	leaf, o := crowd(4, 60)
	o.Limits.MaxSearchSteps = 2
	r := expect(t, "over the bound", leaf.c, o, validate.Indeterminate, validate.RevocationUnknown)
	if !r.LimitReached {
		t.Error("the limit is not reported")
	}
	o.Limits.MaxSearchSteps = 0
	o.Budget = validate.NewBudget(0, 2)
	expect(t, "over the shared bound", leaf.c, o, validate.Indeterminate, validate.RevocationUnknown)
}

// madeUp is a certificate anyone can make: the authority's name, a key of
// choice, signed by a stranger.
func madeUp(key pkix.PublicKeyInfo, usage x509.KeyUsage) *pkix.Certificate {
	by := issue("Stranger", nil, true, x509.KeyUsageCertSign, now.Add(-day), now.Add(day))
	return must(pkix.CreateCertificate(&pkix.CertificateTemplate{
		Subject: must(pkix.ParseNameString("CN=Root")), PublicKey: key, SerialNumber: big.NewInt(1 << 41),
		NotBefore: now.Add(-day), NotAfter: now.Add(day), Extensions: pkix.Extensions{must(pkix.KeyUsageExtension(usage))},
	}, by.c, by.k, nil))
}

// unknownKey is a key of an algorithm nothing implements.
func unknownKey() pkix.PublicKeyInfo {
	type algorithm struct{ ID asn1.ObjectIdentifier }
	return must(pkix.ParsePublicKeyInfo(must(asn1.Marshal(struct {
		Algorithm algorithm
		Key       asn1.BitString
	}{algorithm{asn1.ObjectIdentifier{1, 3, 9999, 1}}, asn1.BitString{Bytes: []byte{1, 2, 3}, BitLength: 24}}))))
}

// A key that checks nothing does not stand for the issuer's.
func TestAnchorTargetBesideMadeUpIssuers(t *testing.T) {
	root := newRoot()
	pinned := endEntity(root)
	base := validate.Options{Anchors: validate.Anchors(pinned.c), Time: now, Revocation: validate.RequireAll}
	byList, byResponse := base, base
	byList.CRLs = []*pkix.CRL{revoking(root, pinned.c)}
	byResponse.OCSP = []*pkix.OCSPBasicResponse{answer(root, root, pinned.c, pkix.OCSPRevoked, now, now, now.Add(day))}
	for name, junk := range map[string]*pkix.Certificate{
		"unknown key":               madeUp(unknownKey(), x509.KeyUsageDigitalSignature),
		"unknown key that signs":    madeUp(unknownKey(), x509.KeyUsageCRLSign),
		"authority's key, no lists": madeUp(root.c.PublicKey, x509.KeyUsageDigitalSignature),
	} {
		for _, o := range []validate.Options{byList, byResponse} {
			o.Intermediates = []*pkix.Certificate{junk}
			// The authority's own key reads a response whoever wraps it.
			if name == "authority's key, no lists" && len(o.OCSP) > 0 {
				expect(t, name, pinned.c, o, validate.Invalid, validate.RevocationRevoked)
				continue
			}
			expect(t, name, pinned.c, o, validate.Indeterminate, validate.RevocationUnknown)
		}
		// Beside the issuer's certificate the made up one changes nothing.
		o := base
		o.Anchors = validate.Anchors(root.c, pinned.c)
		o.Intermediates, o.CRLs = []*pkix.Certificate{junk}, []*pkix.CRL{clean(root)}
		expect(t, name+", sound", pinned.c, o, validate.Valid, validate.RevocationGood)
		o.Anchors, o.Intermediates = base.Anchors, []*pkix.Certificate{junk, root.c}
		expect(t, name+", sound, issuer supplied", pinned.c, o, validate.Valid, validate.RevocationUnknown)
	}
}

// What decides is whether the revocation was read, not which keys were tried:
// a made up certificate that holds the authority's key in another form checks
// the signature of the pinned certificate and reads nothing else.
func TestAnchorTargetBesideRewrittenKeys(t *testing.T) {
	key := must(rsa.GenerateKey(rand.Reader, 2048))
	ca := issue("Root", nil, true, x509.KeyUsageCertSign|x509.KeyUsageCRLSign, now.Add(-day), now.Add(day))
	ca.k = key
	ca.c = must(pkix.CreateCertificate(&pkix.CertificateTemplate{Subject: ca.c.Subject, PublicKey: must(pkix.NewPublicKeyInfo(key.Public())),
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-day), NotAfter: now.Add(day), Extensions: ca.c.Extensions}, nil, key, nil))
	bits := x509.MarshalPKCS1PublicKey(&key.PublicKey)
	extra := must(asn1.Marshal(struct {
		N    *big.Int
		E, X int
	}{key.N, key.E, 0}))
	info := func(oid asn1.ObjectIdentifier, bits []byte) pkix.PublicKeyInfo {
		type algorithm struct {
			ID         asn1.ObjectIdentifier
			Parameters asn1.RawValue `asn1:"optional"`
		}
		a := algorithm{ID: oid}
		// RFC 3279 2.3.1: rsaEncryption has NULL parameters.
		if oid[len(oid)-1] == 1 {
			a.Parameters = asn1.NullRawValue
		}
		return must(pkix.ParsePublicKeyInfo(must(asn1.Marshal(struct {
			Algorithm algorithm
			Key       asn1.BitString
		}{a, asn1.BitString{Bytes: bits, BitLength: 8 * len(bits)}}))))
	}
	rsaEncryption, pss := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	for name, c := range map[string]struct {
		key  pkix.PublicKeyInfo
		sign *pkix.SignatureOptions
	}{
		"an element more":   {info(rsaEncryption, extra), nil},
		"an octet more":     {info(rsaEncryption, append(slices.Clip(bits), 0)), nil},
		"restricted to PSS": {info(pss, bits), &pkix.SignatureOptions{PSS: true}},
	} {
		pinned := must(pkix.CreateCertificate(&pkix.CertificateTemplate{Subject: must(pkix.ParseNameString("CN=leaf")), PublicKey: ca.c.PublicKey,
			SerialNumber: big.NewInt(2), NotBefore: now.Add(-day), NotAfter: now.Add(day)}, ca.c, key, c.sign))
		o := validate.Options{Anchors: validate.Anchors(pinned), Time: now, Revocation: validate.RequireAll,
			Intermediates: []*pkix.Certificate{madeUp(c.key, x509.KeyUsageCRLSign)}}
		byList, byResponse := o, o
		byList.CRLs = []*pkix.CRL{revoking(ca, pinned)}
		byResponse.OCSP = []*pkix.OCSPBasicResponse{answer(ca, ca, pinned, pkix.OCSPRevoked, now, now, now.Add(day))}
		expect(t, name+", a list", pinned, byList, validate.Indeterminate, validate.RevocationUnknown)
		expect(t, name+", a response", pinned, byResponse, validate.Indeterminate, validate.RevocationUnknown)
		// With the authority's certificate the revocation is read.
		byResponse.Intermediates = append(byResponse.Intermediates, ca.c)
		expect(t, name+", the issuer supplied", pinned, byResponse, validate.Invalid, validate.RevocationRevoked)
		byResponse.OCSP = []*pkix.OCSPBasicResponse{answer(ca, ca, pinned, pkix.OCSPGood, now, now, now.Add(day))}
		expect(t, name+", sound", pinned, byResponse, validate.Valid, validate.RevocationUnknown)
	}
}
