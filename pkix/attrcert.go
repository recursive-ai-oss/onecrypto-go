package pkix

import (
	"crypto"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"time"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
)

// IssuerSerial names a certificate by its issuer and serial number.
type IssuerSerial struct {
	Issuer       []GeneralName
	SerialNumber *big.Int
}

// Holder says whom an attribute certificate is about (RFC 5755 4.2.2). At least
// one field is set.
type Holder struct {
	BaseCertificateID *IssuerSerial
	EntityName        []GeneralName
	// ObjectDigestInfo is the received encoding, not decoded.
	ObjectDigestInfo []byte
}

// AttributeCertificate is an attribute certificate (RFC 5755) as received. Its
// attributes count for nothing until the issuer's signature, authority and the
// times have been checked.
type AttributeCertificate struct {
	// Raw is the whole structure and RawTBS the acinfo, both as received.
	Raw, RawTBS []byte
	Holder      Holder
	// Issuer holds the names of the issuer.
	Issuer             []GeneralName
	SerialNumber       *big.Int
	NotBefore          time.Time
	NotAfter           time.Time
	Attributes         []Attribute
	IssuerUniqueID     *asn1.BitString
	Extensions         Extensions
	SignatureAlgorithm AlgorithmIdentifier
	Signature          []byte
}

// ParseAttributeCertificate reads one attribute certificate with the default
// limits.
func ParseAttributeCertificate(data []byte) (*AttributeCertificate, error) {
	return ParseOptions{}.ParseAttributeCertificate(data)
}

// ParseAttributeCertificate reads one attribute certificate of version 2. The
// result aliases a copy of data.
func (o ParseOptions) ParseAttributeCertificate(data []byte) (*AttributeCertificate, error) {
	const what = "attribute certificate"
	o = o.withDefaults()
	e, err := decodeCopy(data, o.MaxSize, what)
	if err != nil {
		return nil, err
	}
	tbs, alg, sig, err := signed(e, what)
	if err != nil {
		return nil, err
	}
	a := &AttributeCertificate{Raw: e.Raw, RawTBS: tbs.Raw, SignatureAlgorithm: alg, Signature: sig}
	f, err := sequence(tbs, 7, 9, what)
	if err != nil {
		return nil, err
	}
	bad := malformed(what)
	if v, err := f[0].Int64(); err != nil || !f[0].IsUniversal(der.TagInteger) {
		return nil, bad
	} else if v != 1 {
		return nil, errs.New(errs.ErrUnsupported, "pkix: attribute certificate version not supported")
	}
	if a.Holder, err = holderOf(f[1]); err != nil {
		return nil, err
	}
	if a.Issuer, err = attributeIssuer(f[2]); err != nil {
		return nil, err
	}
	inner, err := ParseAlgorithmIdentifier(f[3])
	if err != nil || !inner.Equal(alg) {
		return nil, malformed(what + ": signature algorithms differ")
	}
	if !f[4].IsUniversal(der.TagInteger) {
		return nil, bad
	}
	if a.SerialNumber, err = f[4].BigInt(); err != nil {
		return nil, derError(what, err)
	}
	validity, err := sequence(f[5], 2, 2, what)
	if err != nil {
		return nil, err
	}
	if a.NotBefore, err = generalizedTime(validity[0], what); err != nil {
		return nil, err
	}
	if a.NotAfter, err = generalizedTime(validity[1], what); err != nil {
		return nil, err
	}
	list, err := sequence(f[6], 0, o.MaxListEntries, what)
	if err != nil {
		return nil, err
	}
	for _, item := range list {
		attribute, err := o.attribute(item)
		if err != nil {
			return nil, err
		}
		a.Attributes = append(a.Attributes, attribute)
	}
	f = f[7:]
	if len(f) > 0 && f[0].IsUniversal(der.TagBitString) {
		bits, unused, err := f[0].BitString()
		if err != nil {
			return nil, bad
		}
		a.IssuerUniqueID, f = &asn1.BitString{Bytes: bits, BitLength: 8*len(bits) - unused}, f[1:]
	}
	if len(f) > 0 {
		if a.Extensions, err = o.extensions(f[0]); err != nil {
			return nil, err
		}
		f = f[1:]
	}
	if len(f) != 0 {
		return nil, bad
	}
	return a, nil
}

func issuerSerialOf(e der.Element) (*IssuerSerial, error) {
	const what = "issuer and serial number"
	f, err := fields(e, 3, what)
	if err != nil || len(f) < 2 || !f[0].IsUniversal(der.TagSequence) || !f[1].IsUniversal(der.TagInteger) {
		return nil, malformed(what)
	}
	out := &IssuerSerial{}
	if out.Issuer, err = generalNamesOf(f[0]); err != nil {
		return nil, err
	}
	if out.SerialNumber, err = f[1].BigInt(); err != nil {
		return nil, derError(what, err)
	}
	return out, nil
}

func holderOf(e der.Element) (Holder, error) {
	const what = "attribute certificate holder"
	var h Holder
	f, err := sequence(e, 1, 3, what)
	if err != nil {
		return h, err
	}
	err = tagged(f, what, func(e der.Element) (err error) {
		switch e.Tag {
		case 0:
			h.BaseCertificateID, err = issuerSerialOf(e)
		case 1:
			h.EntityName, err = generalNamesOf(e)
		case 2:
			h.ObjectDigestInfo = e.Raw
		default:
			return malformed(what)
		}
		return err
	})
	return h, err
}

// attributeIssuer reads AttCertIssuer: the names of the v1Form, or the
// issuerName of the v2Form (RFC 5755 4.2.3).
func attributeIssuer(e der.Element) ([]GeneralName, error) {
	const what = "attribute certificate issuer"
	if e.IsUniversal(der.TagSequence) {
		return generalNamesOf(e)
	}
	if !e.IsContext(0) {
		return nil, malformed(what)
	}
	f, err := fields(e, 3, what)
	if err != nil {
		return nil, err
	}
	if len(f) == 0 || !f[0].IsUniversal(der.TagSequence) {
		return nil, errs.New(errs.ErrUnsupported, "pkix: attribute certificate issuer not named")
	}
	return generalNamesOf(f[0])
}

// PEM returns the attribute certificate as a PEM block.
func (a *AttributeCertificate) PEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "ATTRIBUTE CERTIFICATE", Bytes: a.Raw})
}

// VerifySignature checks the signature under the issuer's key.
func (a *AttributeCertificate) VerifySignature(issuer PublicKeyInfo, opts *VerifyOptions) (SignatureInfo, error) {
	return issuer.Verify(a.SignatureAlgorithm, a.RawTBS, a.Signature, opts)
}

// AttributeCertificateTemplate is what goes into a new attribute certificate.
type AttributeCertificateTemplate struct {
	Holder    Holder
	NotBefore time.Time
	NotAfter  time.Time
	// SerialNumber must be positive and at most 20 octets; nil makes a random
	// one.
	SerialNumber *big.Int
	Attributes   []Attribute
	Extensions   Extensions
}

// PrepareAttributeCertificate is the first half of
// [CreateAttributeCertificate].
func PrepareAttributeCertificate(t *AttributeCertificateTemplate, issuer *Certificate, opts *SignatureOptions) (*Prepared, error) {
	if t == nil || issuer == nil {
		return nil, malformed("attribute certificate template or issuer (nil)")
	}
	h := t.Holder
	if h.BaseCertificateID == nil && h.EntityName == nil && h.ObjectDigestInfo == nil {
		return nil, refused("an attribute certificate needs a holder")
	}
	if t.NotBefore.IsZero() || t.NotAfter.Before(t.NotBefore) {
		return nil, refused("the validity period is empty")
	}
	if len(t.Attributes) == 0 {
		return nil, refused("an attribute certificate needs an attribute (RFC 5755 4.2.7)")
	}
	serial := t.SerialNumber
	if serial == nil {
		var err error
		if serial, err = NewSerialNumber(opts.value().Rand, 20); err != nil {
			return nil, err
		}
	}
	if serial.Sign() <= 0 || serial.BitLen() > 159 {
		return nil, refused("the serial number must be positive and at most 20 octets")
	}
	return newPrepared(preparedAttributeCertificate, issuer.PublicKey, opts, func(b *der.Builder, algorithm AlgorithmIdentifier) (err error) {
		fail := func(e error) {
			if e != nil && err == nil {
				err = e
			}
		}
		b.Sequence(func(b *der.Builder) {
			b.Int64(1)
			b.Sequence(func(b *der.Builder) {
				if id := h.BaseCertificateID; id != nil {
					b.Constructed(der.ClassContext, 0, func(b *der.Builder) {
						fail(writeNames(b, der.ClassUniversal, der.TagSequence, id.Issuer))
						if id.SerialNumber == nil {
							fail(malformed("holder serial number"))
							return
						}
						b.BigInt(id.SerialNumber)
					})
				}
				if h.EntityName != nil {
					fail(writeNames(b, der.ClassContext, 1, h.EntityName))
				}
				if h.ObjectDigestInfo != nil {
					if e, derr := parseOptions.Decode(h.ObjectDigestInfo); derr != nil || !e.IsContext(2) {
						fail(malformed("object digest info"))
					}
					b.Raw(h.ObjectDigestInfo)
				}
			})
			// v2Form with the issuer's subject as its one name.
			b.Constructed(der.ClassContext, 0, func(b *der.Builder) {
				b.Sequence(func(b *der.Builder) {
					b.Explicit(uint32(DirectoryName), func(b *der.Builder) { b.Raw(issuer.Subject.Raw) })
				})
			})
			writeAlgorithm(b, algorithm)
			b.BigInt(serial)
			b.Sequence(func(b *der.Builder) {
				fail(writeGeneralizedTime(b, der.ClassUniversal, der.TagGeneralizedTime, t.NotBefore))
				fail(writeGeneralizedTime(b, der.ClassUniversal, der.TagGeneralizedTime, t.NotAfter))
			})
			b.Sequence(func(b *der.Builder) {
				for _, a := range t.Attributes {
					fail(writeAttribute(b, a))
				}
			})
			if len(t.Extensions) > 0 {
				fail(writeExtensions(b, t.Extensions))
			}
		})
		return err
	})
}

// CompleteAttributeCertificate adds the signature to a prepared attribute
// certificate, after checking it.
func (p *Prepared) CompleteAttributeCertificate(signature []byte) (*AttributeCertificate, error) {
	raw, err := p.complete(preparedAttributeCertificate, signature)
	if err != nil {
		return nil, err
	}
	return ParseAttributeCertificate(raw)
}

// CreateAttributeCertificate makes an attribute certificate issued by the
// subject of issuer and signed by signer, which must hold its key.
func CreateAttributeCertificate(t *AttributeCertificateTemplate, issuer *Certificate, signer crypto.Signer, opts *SignatureOptions) (*AttributeCertificate, error) {
	if issuer == nil {
		return nil, malformed("issuer (nil)")
	}
	if _, err := issuerKey(issuer, signer); err != nil {
		return nil, err
	}
	p, err := PrepareAttributeCertificate(t, issuer, opts)
	if err != nil {
		return nil, err
	}
	signature, err := p.sign(signer, opts)
	if err != nil {
		return nil, err
	}
	return p.CompleteAttributeCertificate(signature)
}
