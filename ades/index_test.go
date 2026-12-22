package ades

import (
	"context"
	"crypto"
	_ "crypto/md5"
	_ "crypto/sha1"
	"crypto/x509"
	"encoding/asn1"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

// The hash of the index of an archive time-stamp is put to the policy, and MD5
// is refused whatever the policy allows.
func TestArchiveIndexHash(t *testing.T) {
	check := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	ca, err := pkix.CreateCA("Root")
	check(err)
	id, err := ca.IssueSigner("signer@example.org")
	check(err)
	tsa, err := ca.IssueTimeStamping("TSA")
	check(err)
	x := func(c *pkix.Certificate) *x509.Certificate {
		out, err := c.X509()
		check(err)
		return out
	}
	stamper := TimestamperFunc(func(_ context.Context, _ crypto.Hash, sum []byte) ([]byte, error) {
		var b der.Builder
		b.Sequence(func(b *der.Builder) {
			b.Int64(1)
			b.OID(asn1.ObjectIdentifier{1, 2, 3, 4})
			b.Sequence(func(b *der.Builder) {
				b.Sequence(func(b *der.Builder) { b.OID(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}) })
				b.OctetString(sum)
			})
			b.Int64(1)
			b.Primitive(der.ClassUniversal, der.TagGeneralizedTime, []byte(time.Now().UTC().Format("20060102150405Z")))
		})
		info, err := b.Bytes()
		check(err)
		return cms.SignBytes(info, []cms.Signer{{Key: tsa.PrivateKey, Certificate: x(tsa.Certificate)}},
			&cms.SignOptions{ContentType: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}})
	})
	message, err := SignCAdES(context.Background(), []byte("content"), cms.Signer{Key: id.PrivateKey, Certificate: x(id.Certificate)}, nil)
	check(err)

	// archived adds an archive time-stamp whose index is made with hash,
	// which the writer of this package would refuse.
	archived := func(hash crypto.Hash, oid asn1.ObjectIdentifier) []byte {
		o := (*VerifyOptions)(nil).clone()
		d, err := parseCAdES(message, &o)
		check(err)
		check(d.verifyIntegrity(nil, &o, &evidence{}, hash))
		si := d.sd.Signers[0]
		elements, err := d.elements(si)
		check(err)
		var b der.Builder
		b.Sequence(func(b *der.Builder) {
			b.Sequence(func(b *der.Builder) { b.OID(oid) })
			for _, list := range elements {
				b.Sequence(func(b *der.Builder) {
					for _, e := range list {
						b.OctetString(digest(hash, e))
					}
				})
			}
		})
		raw, err := b.Bytes()
		check(err)
		input, err := d.archiveInput(si, &atsIndex{hash: hash, raw: raw})
		check(err)
		token, err := stamper(context.Background(), crypto.SHA256, digest(crypto.SHA256, input))
		check(err)
		token, err = cms.Augment(token, cms.Additions{UnsignedAttributes: []cms.Attribute{{Type: oidATSHashIndexV3, Values: [][]byte{raw}}}}, o.Policy.Limits)
		check(err)
		out, err := cms.Augment(message, cms.Additions{UnsignedAttributes: []cms.Attribute{{Type: oidArchiveTimestampV3, Values: [][]byte{token}}}}, o.Policy.Limits)
		check(err)
		return out
	}
	allowing := policy.Standard()
	allowing.AllowExistingMD5()
	for _, c := range []struct {
		name   string
		hash   crypto.Hash
		oid    asn1.ObjectIdentifier
		policy *policy.Policy
		status Check
	}{
		{"SHA-256", crypto.SHA256, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}, nil, Passed},
		{"MD5", crypto.MD5, asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 5}, allowing, Failed},
		{"SHA-1, refused by the policy", crypto.SHA1, asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}, policy.Strict(), Failed},
		{"SHA-1, flagged by the standard policy", crypto.SHA1, asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}, policy.Standard(), Passed},
	} {
		res, err := VerifyCAdES(archived(c.hash, c.oid), nil, &VerifyOptions{Roots: []*x509.Certificate{x(ca.Certificate)}, Policy: c.policy, AllowUnknownRevocation: true})
		if res == nil || len(res.Signatures) != 1 || len(res.Signatures[0].Timestamps) != 1 {
			t.Fatal(c.name, err)
		}
		got := res.Signatures[0].Timestamps[0]
		if got.Status != c.status {
			t.Error(c.name, got.Status, got.Error)
		}
		flagged := len(got.Warnings) == 1 && got.Warnings[0].Algorithm == policy.SHA1 && got.Warnings[0].Verdict == policy.Flagged
		if want := c.hash == crypto.SHA1 && c.status == Passed; flagged != want || !want && len(got.Warnings) != 0 {
			t.Error(c.name, "warnings", got.Warnings)
		}
	}
}
