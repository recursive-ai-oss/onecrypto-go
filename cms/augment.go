package cms

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"slices"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

// id-ri-ocsp-response (RFC 5940 2.1).
var oidRevocationOCSP = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 16, 2}

// Additions is what [Augment] adds to a SignedData. None of it is covered by a
// signature of the message.
type Additions struct {
	// UnsignedAttributes are added to the signer with index SignerIndex, for
	// example a signature timestamp. Each value is in DER. The attributes only
	// signed attributes may hold are refused; countersignatures made with
	// [Countersign] are preferable to hand-made ones.
	UnsignedAttributes []Attribute
	// SignerIndex is the signer that gets UnsignedAttributes, as an index in
	// SignedData.Signers. It is ignored when there are none.
	SignerIndex int
	// Certificates, CRLs (encoded CertificateLists) and OCSPResponses (encoded
	// OCSPResponses, carried as RFC 5940 describes) are carried in the message.
	// Those already there are not repeated. Nothing about them is verified.
	Certificates []*x509.Certificate
	// PKIXCertificates is Certificates in the form that also holds keys
	// crypto/x509 cannot; set one of the two.
	PKIXCertificates []*pkix.Certificate
	CRLs             [][]byte
	OCSPResponses    [][]byte
}

// Augment adds to a SignedData and returns the new message, as is done to keep
// with a signature what will later be needed to verify it. The content, the
// signed attributes and the signatures keep their received octets. msg is not
// verified. The zero Limits means the defaults.
//
// The result is DER when msg is. Certificates, revocation data, attributes and
// signer infos are sets, ordered by their encoding, so a signer may move to
// another index.
func Augment(msg []byte, add Additions, limits policy.Limits) ([]byte, error) {
	l := limits.WithDefaults()
	sd, err := ParseSignedData(msg, l)
	if err != nil {
		return nil, err
	}
	a := amendment{signer: -1}
	if len(add.UnsignedAttributes) > 0 {
		if add.SignerIndex < 0 || add.SignerIndex >= len(sd.Signers) {
			return nil, malformed("call: the message has no signer with this index")
		}
		if err := checkExtraAttributes(add.UnsignedAttributes, false); err != nil {
			return nil, err
		}
		a.signer, a.attributes = add.SignerIndex, add.UnsignedAttributes
	}
	if len(add.Certificates) > 0 && len(add.PKIXCertificates) > 0 {
		return nil, errBothForms
	}
	for _, c := range add.Certificates {
		if c == nil || len(c.Raw) == 0 {
			return nil, malformed("certificate")
		}
		a.certificates = append(a.certificates, c.Raw)
	}
	for _, c := range add.PKIXCertificates {
		if c == nil || len(c.Raw) == 0 {
			return nil, malformed("certificate")
		}
		a.certificates = append(a.certificates, c.Raw)
	}
	// whole reports whether data is exactly one SEQUENCE in DER.
	whole := func(data []byte) bool {
		o := derOptions(l)
		o.DER = true
		e, err := o.Decode(data)
		return err == nil && e.IsUniversal(der.TagSequence)
	}
	for _, crl := range add.CRLs {
		if !whole(crl) {
			return nil, malformed("revocation list")
		}
		a.crls = append(a.crls, crl)
	}
	for _, response := range add.OCSPResponses {
		if !whole(response) {
			return nil, malformed("OCSP response")
		}
		// other [1] IMPLICIT OtherRevocationInfoFormat (RFC 5652 10.2.1).
		var b der.Builder
		b.Constructed(der.ClassContext, 1, func(b *der.Builder) {
			b.OID(oidRevocationOCSP)
			b.Raw(response)
		})
		choice, err := b.Bytes()
		if err != nil {
			return nil, err
		}
		a.crls = append(a.crls, choice)
	}
	return amend(msg, a, l)
}

// amendment is what amend adds. signer is -1 when no signer changes.
type amendment struct {
	signer     int
	attributes []Attribute
	// certificates and crls are CertificateChoices and RevocationInfoChoices.
	certificates, crls [][]byte
}

// amend rebuilds a message that ParseSignedData accepted. Everything it does
// not add to keeps its received octets.
func amend(msg []byte, a amendment, limits policy.Limits) ([]byte, error) {
	_, inner, err := parseContentInfo(msg, limits)
	if err != nil {
		return nil, err
	}
	f, err := members(inner, 6, "SignedData")
	if err != nil {
		return nil, err
	}
	signers, err := counted(f[len(f)-1], limits.MaxSigners, "signer")
	if err != nil {
		return nil, err
	}
	var changed []byte
	if a.signer >= 0 {
		if changed, err = amendSigner(signers[a.signer], a.attributes, limits); err != nil {
			return nil, err
		}
	}

	// merged returns the members of the [tag] field, if there is one, with
	// more added.
	rest := f[3 : len(f)-1]
	merged := func(tag uint32, more [][]byte) ([][]byte, error) {
		var out [][]byte
		for _, e := range rest {
			if e.IsContext(tag) {
				items, err := counted(e, limits.MaxCertificates, "certificate or revocation data")
				if err != nil {
					return nil, err
				}
				for _, i := range items {
					out = append(out, i.Raw)
				}
			}
		}
		if len(more) > limits.MaxCertificates {
			return nil, limited("certificate or revocation data count")
		}
		for _, m := range more {
			if !slices.ContainsFunc(out, func(o []byte) bool { return bytes.Equal(o, m) }) {
				out = append(out, m)
			}
		}
		// A message past the limit could not be read again.
		if len(out) > limits.MaxCertificates {
			return nil, limited("certificate or revocation data count")
		}
		return out, nil
	}
	var lists [2][][]byte
	for tag, more := range [][][]byte{a.certificates, a.crls} {
		if lists[tag], err = merged(uint32(tag), more); err != nil {
			return nil, err
		}
	}
	// RFC 5652 5.1: revocation data of another format makes the version 5.
	version := f[0].Raw
	if slices.ContainsFunc(lists[1], func(c []byte) bool { return len(c) > 0 && c[0] == 0xa1 }) {
		version = []byte{byte(der.TagInteger), 1, 5}
	}

	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.OID(OIDSignedData)
		b.Explicit(0, func(b *der.Builder) {
			b.Sequence(func(b *der.Builder) {
				b.Raw(version)
				b.Raw(f[1].Raw)
				b.Raw(f[2].Raw)
				for tag, list := range lists {
					if len(list) > 0 {
						b.SetOf(der.ClassContext, uint32(tag), func(b *der.Builder) {
							for _, i := range list {
								b.Raw(i)
							}
						})
					}
				}
				b.Set(func(b *der.Builder) {
					for i, e := range signers {
						if i == a.signer {
							b.Raw(changed)
						} else {
							b.Raw(e.Raw)
						}
					}
				})
			})
		})
	})
	return b.Bytes()
}

// amendSigner returns a SignerInfo with more unsigned attributes.
func amendSigner(signer der.Element, more []Attribute, limits policy.Limits) ([]byte, error) {
	fields, err := members(signer, 7, "SignerInfo")
	if err != nil {
		return nil, err
	}
	var unsigned []der.Element
	if last := fields[len(fields)-1]; last.IsContext(1) {
		if unsigned, err = counted(last, limits.MaxAttributes, "attribute"); err != nil {
			return nil, err
		}
		fields = fields[:len(fields)-1]
	}
	if len(unsigned)+len(more) > limits.MaxAttributes {
		return nil, limited("attribute count")
	}
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		for _, e := range fields {
			b.Raw(e.Raw)
		}
		b.SetOf(der.ClassContext, 1, func(b *der.Builder) {
			for _, e := range unsigned {
				b.Raw(e.Raw)
			}
			for _, a := range more {
				attributeSet(b, a)
			}
		})
	})
	return b.Bytes()
}
