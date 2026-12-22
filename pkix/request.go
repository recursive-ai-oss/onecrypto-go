package pkix

import (
	"crypto"
	"encoding/asn1"
	"encoding/pem"
	"slices"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
)

var oidExtensionRequest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 14}

// Attribute is an attribute of a request or attribute certificate.
type Attribute struct {
	Type asn1.ObjectIdentifier
	// Values holds the complete encoding of each value.
	Values [][]byte
}

// CertificateRequest is a PKCS #10 certification request (RFC 2986) as
// received. What it asks for is the requester's claim; verifying its signature
// shows only that the requester holds the private key.
type CertificateRequest struct {
	// Raw is the whole request and RawTBS the certificationRequestInfo, both
	// as received.
	Raw, RawTBS []byte
	Subject     Name
	PublicKey   PublicKeyInfo
	// Attributes holds every attribute, the extension request included.
	Attributes []Attribute
	// Extensions are those the request asks for (RFC 2985 5.4.2).
	Extensions         Extensions
	SignatureAlgorithm AlgorithmIdentifier
	Signature          []byte
}

// ParseRequest reads one certification request with the default limits.
func ParseRequest(data []byte) (*CertificateRequest, error) {
	return ParseOptions{}.ParseRequest(data)
}

// ParseRequest reads one certification request in DER or BER. The result
// aliases a copy of data.
func (o ParseOptions) ParseRequest(data []byte) (*CertificateRequest, error) {
	const what = "certification request"
	o = o.withDefaults()
	e, err := decodeCopy(data, o.MaxSize, what)
	if err != nil {
		return nil, err
	}
	tbs, alg, sig, err := signed(e, what)
	if err != nil {
		return nil, err
	}
	r := &CertificateRequest{Raw: e.Raw, RawTBS: tbs.Raw, SignatureAlgorithm: alg, Signature: sig}
	f, err := sequence(tbs, 4, 4, what)
	if err != nil {
		return nil, err
	}
	if v, err := f[0].Int64(); err != nil || !f[0].IsUniversal(der.TagInteger) {
		return nil, malformed(what)
	} else if v != 0 {
		return nil, errs.New(errs.ErrUnsupported, "pkix: request version not supported")
	}
	if r.Subject, err = o.name(f[1]); err != nil {
		return nil, err
	}
	if r.PublicKey, err = publicKeyOf(f[2]); err != nil {
		return nil, err
	}
	if !f[3].IsContext(0) {
		return nil, malformed(what)
	}
	list, err := fields(f[3], o.MaxListEntries, what)
	if err != nil {
		return nil, err
	}
	for _, item := range list {
		a, err := o.attribute(item)
		if err != nil {
			return nil, err
		}
		r.Attributes = append(r.Attributes, a)
		if !a.Type.Equal(oidExtensionRequest) {
			continue
		}
		if r.Extensions != nil || len(a.Values) != 1 {
			return nil, malformed(what + ": extension request")
		}
		v, err := decode(a.Values[0], what)
		if err != nil {
			return nil, err
		}
		if r.Extensions, err = o.extensions(v); err != nil {
			return nil, err
		}
	}
	return r, nil
}

func (o ParseOptions) attribute(e der.Element) (Attribute, error) {
	const what = "attribute"
	f, err := sequence(e, 2, 2, what)
	if err != nil {
		return Attribute{}, err
	}
	var a Attribute
	if a.Type, err = oidOf(f[0]); err != nil || !f[1].IsUniversal(der.TagSet) {
		return Attribute{}, malformed(what)
	}
	values, err := fields(f[1], o.MaxListEntries, what)
	if err != nil {
		return Attribute{}, err
	}
	for _, v := range values {
		a.Values = append(a.Values, v.Raw)
	}
	return a, nil
}

// VerifySignature checks that the request is signed with the key it asks to
// have certified (RFC 2986 3).
func (r *CertificateRequest) VerifySignature(opts *VerifyOptions) (SignatureInfo, error) {
	return r.PublicKey.Verify(r.SignatureAlgorithm, r.RawTBS, r.Signature, opts)
}

// PEM returns the request as a PEM block.
func (r *CertificateRequest) PEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: r.Raw})
}

// RequestTemplate is what goes into a new certification request.
type RequestTemplate struct {
	Subject Name
	// Extensions are asked for in an extension request attribute.
	Extensions Extensions
	// Attributes are added as they are.
	Attributes []Attribute
}

func writeAttribute(b *der.Builder, a Attribute) (err error) {
	b.Sequence(func(b *der.Builder) {
		b.OID(a.Type)
		b.Set(func(b *der.Builder) {
			for _, v := range a.Values {
				if _, e := parseOptions.Decode(v); e != nil {
					err = derError("attribute value", e)
					return
				}
				b.Raw(v)
			}
		})
	})
	return err
}

// PrepareRequest is the first half of [CreateRequest].
func PrepareRequest(t *RequestTemplate, key PublicKeyInfo, opts *SignatureOptions) (*Prepared, error) {
	if t == nil {
		return nil, malformed("request template (nil)")
	}
	subject, err := nameBytes(t.Subject)
	if err != nil {
		return nil, err
	}
	if _, err := ParsePublicKeyInfo(key.Raw); err != nil {
		return nil, err
	}
	attributes := slices.Clone(t.Attributes)
	if len(t.Extensions) > 0 {
		value, err := encode("extension request", func(b *der.Builder) error { return writeExtensions(b, t.Extensions) })
		if err != nil {
			return nil, err
		}
		attributes = append(attributes, Attribute{Type: oidExtensionRequest, Values: [][]byte{value}})
	}
	return newPrepared(preparedRequest, key, opts, func(b *der.Builder, _ AlgorithmIdentifier) (err error) {
		b.Sequence(func(b *der.Builder) {
			b.Int64(0)
			b.Raw(subject)
			b.Raw(key.der())
			b.SetOf(der.ClassContext, 0, func(b *der.Builder) {
				for _, a := range attributes {
					if e := writeAttribute(b, a); e != nil {
						err = e
					}
				}
			})
		})
		return err
	})
}

// CompleteRequest adds the signature to a prepared request, after checking it.
func (p *Prepared) CompleteRequest(signature []byte) (*CertificateRequest, error) {
	raw, err := p.complete(preparedRequest, signature)
	if err != nil {
		return nil, err
	}
	return ParseRequest(raw)
}

// CreateRequest makes a certification request for the signer's key.
func CreateRequest(t *RequestTemplate, signer crypto.Signer, opts *SignatureOptions) (*CertificateRequest, error) {
	key, err := signerKeyInfo(signer)
	if err != nil {
		return nil, err
	}
	p, err := PrepareRequest(t, key, opts)
	if err != nil {
		return nil, err
	}
	signature, err := p.sign(signer, opts)
	if err != nil {
		return nil, err
	}
	return p.CompleteRequest(signature)
}
