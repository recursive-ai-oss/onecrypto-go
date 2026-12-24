package ades

import (
	"testing"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/pkix"
)

// What a message carries for all its signers is read once, however many there
// are, and what one signer carries counts for that signer alone.
func TestEvidenceReadOnce(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	names := []string{"one@example.org", "two@example.org", "three@example.org"}
	var signers []cms.Signer
	var roots []*pkix.Certificate
	var lists [][]byte
	// The first signer has an authority of its own, the others share one.
	for i, name := range []string{"First Root", "Second Root"} {
		ca, err := pkix.NewCA(name)
		must(err)
		for _, n := range names[i : 1+2*i] {
			id, err := ca.IssueSigner(n)
			must(err)
			signers = append(signers, cms.Signer{Key: id.PrivateKey, PKIXCertificate: id.Certificate, PKIXChain: []*pkix.Certificate{ca.Certificate}})
		}
		list, err := ca.Revoke(0)
		must(err)
		roots = append(roots, ca.Certificate)
		lists = append(lists, list.Raw)
	}
	// The message carries the first list, and one signer the second.
	message, err := cms.SignBytes([]byte("content"), signers, &cms.SignOptions{CRLs: lists[:1]})
	must(err)
	opts := &VerifyOptions{PKIXRoots: roots}
	before, _ := VerifyCAdES(message, nil, opts)
	owner := -1
	for i, s := range before.Signatures {
		if s.Revocation != RevocationGood {
			owner = i
		}
	}
	if owner < 0 {
		t.Fatal("every status is known without the second list")
	}
	ownerName := before.Signatures[owner].PKIXCertificate.Subject.String()
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.Explicit(0, func(b *der.Builder) {
			b.Sequence(func(b *der.Builder) { b.Raw(lists[1]) })
		})
	})
	values, err := b.Bytes()
	must(err)
	message, err = cms.Augment(message, cms.Additions{SignerIndex: owner,
		UnsignedAttributes: []cms.Attribute{{Type: oidRevocationValues, Values: [][]byte{values}}}}, opts.clone().Policy.Limits)
	must(err)

	count := map[string]int{}
	readCert, crl := parseCertificate, parseCRL
	defer func() { parseCertificate, parseCRL = readCert, crl }()
	parseCertificate = func(data []byte) *certificate {
		count["certificate "+string(data)]++
		return readCert(data)
	}
	parseCRL = func(data []byte) (*pkix.CRL, error) {
		count["list "+string(data)]++
		return crl(data)
	}
	res, _ := VerifyCAdES(message, nil, opts)
	// Three signers, two authorities and two lists.
	if len(count) != 7 {
		t.Error("read", len(count), "encodings")
	}
	for k, n := range count {
		if n != 1 {
			t.Errorf("%.12s read %d times", k, n)
		}
	}
	if len(res.Signatures) != 3 {
		t.Fatal(len(res.Signatures), "signatures")
	}
	for _, s := range res.Signatures {
		name := s.PKIXCertificate.Subject.String()
		// Of the two under the second root, only the holder of the list is
		// known not to be revoked.
		want := RevocationUnknown
		if name == ownerName || s.PKIXCertificate.Issuer.Match(roots[0].Subject) {
			want = RevocationGood
		}
		if s.Revocation != want {
			t.Error(name, s.Revocation, "want", want, s.Err)
		}
	}
}
