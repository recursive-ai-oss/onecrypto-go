package validate_test

import (
	"crypto/x509"
	"math/big"
	"testing"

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
