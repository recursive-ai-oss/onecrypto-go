package cms_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
	"recursiveai.org/go/onecrypto/policy"
)

// issuedMessage is a message of a signer under a new CA, with a revocation
// list of that CA which names the signer's certificate when revoked is true.
func issuedMessage(revoked bool, listExtensions ...pkix.Extension) (msg []byte, root *pkix.Certificate, list *pkix.CRL, err error) {
	var keys [2]crypto.Signer
	for i := range keys {
		if keys[i], err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			return
		}
	}
	certify := func(name string, key crypto.Signer, parent *pkix.Certificate, extensions ...pkix.Extension) (*pkix.Certificate, error) {
		subject, err := pkix.ParseNameString("CN=" + name)
		if err != nil {
			return nil, err
		}
		public, err := pkix.NewPublicKeyInfo(key.Public())
		if err != nil {
			return nil, err
		}
		return pkix.CreateCertificate(&pkix.CertificateTemplate{
			Subject: subject, PublicKey: public, Extensions: extensions,
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		}, parent, keys[0], nil)
	}
	ca, err := pkix.BasicConstraints{CA: true}.Extension()
	if err != nil {
		return
	}
	usage, err := pkix.KeyUsageExtension(x509.KeyUsageCertSign | x509.KeyUsageCRLSign)
	if err != nil {
		return
	}
	if root, err = certify("root", keys[0], nil, ca, usage); err != nil {
		return
	}
	signer, err := certify("signer", keys[1], root)
	if err != nil {
		return
	}
	template := &pkix.CRLTemplate{ThisUpdate: time.Now().Add(-time.Minute), NextUpdate: time.Now().Add(time.Hour), Number: big.NewInt(1), Extensions: listExtensions}
	if revoked {
		template.Entries = []pkix.RevocationEntry{{SerialNumber: signer.SerialNumber, RevocationDate: time.Now().Add(-time.Minute)}}
	}
	if list, err = pkix.CreateCRL(template, root, keys[0], nil); err != nil {
		return
	}
	msg, err = cms.SignBytes([]byte("a letter"), []cms.Signer{{PKIXCertificate: signer, Key: keys[1]}}, nil)
	return
}

func ExampleVerifyBytes_revocation() {
	msg, root, list, err := issuedMessage(false)
	if err != nil {
		panic(err)
	}
	opts := &cms.VerifyOptions{PKIXRoots: []*pkix.Certificate{root}}
	_, res, err := cms.VerifyBytes(msg, opts)
	// Nothing is wrong but that there is no data: signed, not checked.
	fmt.Println(errors.Is(err, validate.ErrRevocationUnknown), res.Signers[0].Chain, res.Signers[0].Revocation)
	opts.CRLs = []*pkix.CRL{list}
	_, res, err = cms.VerifyBytes(msg, opts)
	fmt.Println(err, res.Signers[0].Chain, res.Signers[0].Revocation)
	// Output:
	// true revocation unknown unknown
	// <nil> trusted good
}

func TestRevocation(t *testing.T) {
	for _, revoked := range []bool{false, true} {
		msg, root, list, err := issuedMessage(revoked)
		if err != nil {
			t.Fatal(err)
		}
		carried, err := cms.Augment(msg, cms.Additions{CRLs: [][]byte{list.Raw}}, policy.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		opts := &cms.VerifyOptions{PKIXRoots: []*pkix.Certificate{root}}
		// Without data nothing is known, and that is not "good".
		accepting := *opts
		accepting.AllowUnknownRevocation = true
		_, res, err := cms.VerifyBytes(msg, &accepting)
		if err != nil || res.Signers[0].Revocation != cms.RevocationUnknown || checkStatus(res.Signers[0], "chain") != cms.CheckRevocationUnknown {
			t.Error(revoked, "without data:", err)
		}
		// The list the message carries counts, as the caller's does.
		given := *opts
		given.CRLs = []*pkix.CRL{list}
		for name, c := range map[string]struct {
			msg  []byte
			opts *cms.VerifyOptions
		}{"given": {msg, &given}, "carried": {carried, opts}} {
			_, res, err := cms.VerifyBytes(c.msg, c.opts)
			s := res.Signers[0]
			if revoked && (err == nil || s.Trusted() || s.Revocation != cms.RevocationRevoked || !s.SignatureValid) {
				t.Error(name, "revoked:", err, s.Chain, s.Revocation)
			}
			if !revoked && (err != nil || s.Revocation != cms.RevocationGood || len(s.Chains) != 1) {
				t.Error(name, "good:", err, s.Chain, s.Revocation)
			}
		}
	}
}
