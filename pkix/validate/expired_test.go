package validate_test

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
)

func timeValue(tag uint32, format string, t time.Time) []byte {
	var b der.Builder
	b.Primitive(der.ClassUniversal, tag, []byte(t.UTC().Format(format)))
	return must(b.Bytes())
}

func generalized(t time.Time) []byte { return timeValue(der.TagGeneralizedTime, "20060102150405Z", t) }

// archived is a "good" answer of the issuer whose single response carries an
// archive cutoff with the given value, none when it is nil.
func archived(issuer party, c *pkix.Certificate, value []byte) *pkix.OCSPBasicResponse {
	id := must(pkix.NewCertID(crypto.SHA1, c, issuer.c))
	var tbs der.Builder
	tbs.Sequence(func(b *der.Builder) {
		b.Explicit(1, func(b *der.Builder) { b.Raw(issuer.c.Subject.Raw) })
		b.Raw(generalized(now))
		b.Sequence(func(b *der.Builder) {
			b.Sequence(func(b *der.Builder) {
				b.Raw(id.Raw)
				b.Primitive(der.ClassContext, 0, nil)
				b.Raw(generalized(now.Add(-time.Hour)))
				b.Explicit(0, func(b *der.Builder) { b.Raw(generalized(now.Add(day))) })
				if value != nil {
					b.Explicit(1, func(b *der.Builder) {
						b.Sequence(func(b *der.Builder) {
							b.Sequence(func(b *der.Builder) {
								b.OID(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 6})
								b.OctetString(value)
							})
						})
					})
				}
			})
		})
	})
	signed := must(tbs.Bytes())
	digest := sha256.Sum256(signed)
	signature := must(issuer.k.Sign(rand.Reader, digest[:], crypto.SHA256))
	var out der.Builder
	out.Sequence(func(b *der.Builder) {
		b.Raw(signed)
		b.Sequence(func(b *der.Builder) { b.OID(asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}) })
		b.BitString(signature)
	})
	return must(pkix.ParseOCSPBasicResponse(must(out.Bytes()), nil))
}

// Data issued after a certificate expired shows it good only when its issuer
// says it still has the status of certificates that expired then.
func TestExpiredCertificateStatus(t *testing.T) {
	root := newRoot()
	expiry := now.Add(-10 * day)
	leaf := issue("leaf", &root, false, x509.KeyUsageDigitalSignature, now.Add(-50*day), expiry)
	kept := func(critical bool, values ...[]byte) *pkix.CRL {
		template := &pkix.CRLTemplate{ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(day), Number: big.NewInt(7)}
		for _, v := range values {
			template.Extensions = append(template.Extensions,
				pkix.Extension{ID: asn1.ObjectIdentifier{2, 5, 29, 60}, Critical: critical, Value: v})
		}
		return must(pkix.CreateCRL(template, root.c, root.k, nil))
	}
	base := validate.Options{Anchors: validate.Anchors(root.c), Time: now.Add(-20 * day), DataTime: now,
		PastTime: true, Revocation: validate.RequireAll}
	for _, c := range []struct {
		name  string
		value []byte
		good  bool
	}{
		{"nothing said", nil, false},
		{"kept from before the expiry", generalized(expiry.Add(-day)), true},
		{"kept from the expiry", generalized(expiry), true},
		{"kept from after the expiry", generalized(expiry.Add(time.Second)), false},
		{"a UTCTime", timeValue(der.TagUTCTime, "060102150405Z", expiry.Add(-day)), false},
		{"not a time", []byte{5, 0}, false},
		{"an octet after the time", append(generalized(expiry.Add(-day)), 0), false},
		{"empty", []byte{}, false},
	} {
		verdict, status := validate.Indeterminate, validate.RevocationUnknown
		if c.good {
			verdict, status = validate.Valid, validate.RevocationGood
		}
		o := base
		if c.value == nil {
			o.CRLs = []*pkix.CRL{kept(false)}
		} else {
			o.CRLs = []*pkix.CRL{kept(false, c.value)}
		}
		expect(t, "CRL, "+c.name, leaf.c, o, verdict, status)
		o.CRLs, o.OCSP = nil, []*pkix.OCSPBasicResponse{archived(root, leaf.c, c.value)}
		expect(t, "OCSP, "+c.name, leaf.c, o, verdict, status)
	}
}
