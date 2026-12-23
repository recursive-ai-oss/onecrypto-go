package validate_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"testing"

	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
	"recursiveai.org/go/onecrypto/policy"
)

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
