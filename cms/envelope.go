package cms

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"io"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

// envelope holds everything of an EnvelopedData, AuthEnvelopedData,
// EncryptedData, AuthenticatedData, DigestedData or CompressedData except the
// content.
type envelope struct {
	outer                  asn1.ObjectIdentifier
	version                int
	originatorCertificates []*pkix.Certificate
	crls                   [][]byte
	recipients             []*RecipientInfo
	contentType            asn1.ObjectIdentifier
	// algorithm encrypts the content, or computes the MAC of an
	// AuthenticatedData.
	algorithm pkix.AlgorithmIdentifier
	// digest is the digestAlgorithm of an AuthenticatedData. In the other types
	// that carry their content in the clear, algorithm compresses or digests
	// it.
	digest *pkix.AlgorithmIdentifier

	// What follows the content. authDER is the received encoding of the
	// authenticated attributes under the SET OF tag, which is what the tag or
	// MAC covers (RFC 5083 2.2, RFC 5652 9.2).
	authAttributes  []Attribute
	authDER         []byte
	mac             []byte
	otherAttributes []Attribute // unprotected or unauthenticated
}

// envelopeReader reads a message as a stream: everything up to the content,
// then the content from the reader in content, then, with finish, the rest.
type envelopeReader struct {
	s *signedReader
	l policy.Limits
	envelope
	// content is nil when the content is detached.
	content io.Reader
	// explicit is true when the content sits inside an explicit tag, as in
	// AuthenticatedData.
	explicit bool
}

// openEnvelope reads msg up to the content of a message whose type is one of
// types.
func openEnvelope(msg io.Reader, l policy.Limits, types ...asn1.ObjectIdentifier) (*envelopeReader, error) {
	s := &signedReader{r: der.NewReader(msg, derOptions(l)), budget: l.MaxMessageOverhead, what: "message"}
	r := &envelopeReader{s: s, l: l}
	if err := s.enter(der.ClassUniversal, der.TagSequence); err != nil {
		return nil, err
	}
	var err error
	if r.outer, err = r.oid(); err != nil {
		return nil, err
	}
	known := false
	for _, t := range types {
		known = known || t.Equal(r.outer)
	}
	if !known {
		return nil, malformed("message: not the expected content type")
	}
	if err := s.enter(der.ClassContext, 0); err != nil {
		return nil, err
	}
	if err := s.enter(der.ClassUniversal, der.TagSequence); err != nil {
		return nil, err
	}
	e, err := s.element()
	if err != nil {
		return nil, err
	}
	if r.version, err = versionOf(e, "message"); err != nil {
		return nil, err
	}
	if r.outer.Equal(OIDEnvelopedData) || r.outer.Equal(OIDAuthEnvelopedData) || r.outer.Equal(OIDAuthenticatedData) {
		if err := r.readRecipients(); err != nil {
			return nil, err
		}
	}
	if r.outer.Equal(OIDAuthenticatedData) || r.outer.Equal(OIDDigestedData) || r.outer.Equal(OIDCompressedData) {
		return r, r.openEncapsulated()
	}
	return r, r.openEncrypted()
}

func (r *envelopeReader) oid() (asn1.ObjectIdentifier, error) {
	e, err := r.s.element()
	if err != nil {
		return nil, err
	}
	if !e.IsUniversal(der.TagOID) {
		return nil, malformed("object identifier")
	}
	return e.OID()
}

func (r *envelopeReader) algorithmIdentifier() (pkix.AlgorithmIdentifier, error) {
	e, err := r.s.element()
	if err != nil {
		return pkix.AlgorithmIdentifier{}, err
	}
	return pkix.ParseAlgorithmIdentifier(e)
}

func (r *envelopeReader) readRecipients() error {
	e, err := r.s.element()
	if err != nil {
		return err
	}
	if e.IsContext(0) {
		if r.originatorCertificates, r.crls, err = originatorInfo(e, r.l); err != nil {
			return err
		}
		if e, err = r.s.element(); err != nil {
			return err
		}
	}
	p := recipientParser{limits: r.l}
	r.recipients, err = p.set(e)
	return err
}

// openEncrypted enters EncryptedContentInfo (RFC 5652 6.1).
func (r *envelopeReader) openEncrypted() error {
	s := r.s
	if err := s.enter(der.ClassUniversal, der.TagSequence); err != nil {
		return err
	}
	var err error
	if r.contentType, err = r.oid(); err != nil {
		return err
	}
	if r.algorithm, err = r.algorithmIdentifier(); err != nil {
		return err
	}
	h, err := s.r.Next()
	switch {
	case errors.Is(err, io.EOF):
		return nil
	case err != nil:
		return err
	case !h.Is(der.ClassContext, 0):
		return malformed("encrypted content")
	}
	r.content = s.r.OctetString()
	return nil
}

// openEncapsulated reads the algorithms of an AuthenticatedData, DigestedData
// or CompressedData and enters its EncapsulatedContentInfo (RFC 5652 5.2).
func (r *envelopeReader) openEncapsulated() error {
	s := r.s
	var err error
	if r.algorithm, err = r.algorithmIdentifier(); err != nil {
		return err
	}
	h, err := s.next()
	if err != nil {
		return err
	}
	if h.Is(der.ClassContext, 1) && r.outer.Equal(OIDAuthenticatedData) {
		// digestAlgorithm [1] IMPLICIT DigestAlgorithmIdentifier.
		e, err := s.buffer()
		if err != nil {
			return err
		}
		a, err := implicitAlgorithm(e)
		if err != nil {
			return err
		}
		r.digest = &a
		if h, err = s.next(); err != nil {
			return err
		}
	}
	if !h.Is(der.ClassUniversal, der.TagSequence) || !h.Constructed {
		return malformed("encapsulated content")
	}
	if err := s.r.Enter(); err != nil {
		return err
	}
	if r.contentType, err = r.oid(); err != nil {
		return err
	}
	h, err = s.r.Next()
	switch {
	case errors.Is(err, io.EOF):
		return nil
	case err != nil:
		return err
	case !h.Is(der.ClassContext, 0) || !h.Constructed:
		return malformed("encapsulated content")
	}
	if err := s.r.Enter(); err != nil {
		return err
	}
	if h, err = s.next(); err != nil {
		return err
	}
	if !h.Is(der.ClassUniversal, der.TagOctetString) {
		return unsupported("content that is not an OCTET STRING")
	}
	r.content, r.explicit = s.r.OctetString(), true
	return nil
}

// implicitAlgorithm reads an implicitly tagged AlgorithmIdentifier.
func implicitAlgorithm(e der.Element) (pkix.AlgorithmIdentifier, error) {
	if !e.Constructed {
		return pkix.AlgorithmIdentifier{}, malformed("algorithm identifier")
	}
	untagged := append(der.AppendHeader(nil, der.ClassUniversal, der.TagSequence, true, len(e.Content)), e.Content...)
	s, err := der.Options{MaxDepth: 8, MaxElements: 16}.Decode(untagged)
	if err != nil {
		return pkix.AlgorithmIdentifier{}, err
	}
	return pkix.ParseAlgorithmIdentifier(s)
}

// finish passes over what is left of the content and reads what follows it, to
// the end of the message.
func (r *envelopeReader) finish() error {
	s := r.s
	if r.content != nil {
		if _, err := io.Copy(io.Discard, r.content); err != nil {
			return err
		}
	}
	if r.explicit {
		if err := s.leave(); err != nil { // [0]
			return err
		}
	}
	if err := s.leave(); err != nil { // content info
		return err
	}
	var trailer []der.Element
	for {
		_, err := s.r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if len(trailer) == 3 {
			return malformed("message: unexpected element")
		}
		e, err := s.buffer()
		if err != nil {
			return err
		}
		trailer = append(trailer, e)
	}
	if err := r.setTrailer(trailer); err != nil {
		return err
	}
	// The content type's SEQUENCE, the explicit tag, ContentInfo, and nothing
	// after it.
	for range 4 {
		if err := s.leave(); err != nil {
			return err
		}
	}
	return nil
}

func (r *envelopeReader) setTrailer(f []der.Element) error {
	bad := malformed("message: unexpected element")
	optional := func(tag uint32, dst *[]Attribute) error {
		if len(f) == 0 || !f[0].IsContext(tag) {
			return nil
		}
		a, err := parseAttributes(f[0], r.l.MaxAttributes)
		if err != nil {
			return err
		}
		// UnprotectedAttributes and the like are SET SIZE (1..MAX).
		if len(a) == 0 {
			return malformed("attributes: empty")
		}
		*dst, f = a, f[1:]
		return nil
	}
	// authenticated reads the attributes that the tag or MAC covers.
	authenticated := func(tag uint32) error {
		if len(f) == 0 || !f[0].IsContext(tag) {
			return nil
		}
		e, raw := f[0], f[0].Raw
		if err := optional(tag, &r.authAttributes); err != nil {
			return err
		}
		if err := checkDERLengths(e, r.l); err != nil {
			return err
		}
		r.authDER = bytes.Clone(raw)
		r.authDER[0] = 0x31
		return nil
	}
	mac := func() error {
		if len(f) == 0 {
			return bad
		}
		var err error
		r.mac, err = octetsOf(f[0], "message authentication code")
		f = f[1:]
		return err
	}
	var err error
	switch {
	case r.outer.Equal(OIDAuthEnvelopedData):
		if err = authenticated(1); err == nil {
			if err = mac(); err == nil {
				err = optional(2, &r.otherAttributes)
			}
		}
	case r.outer.Equal(OIDAuthenticatedData):
		if err = authenticated(2); err == nil {
			if err = mac(); err == nil {
				err = optional(3, &r.otherAttributes)
			}
		}
	case r.outer.Equal(OIDDigestedData):
		err = mac() // the digest
	case r.outer.Equal(OIDCompressedData):
	default:
		err = optional(1, &r.otherAttributes)
	}
	if err == nil && len(f) != 0 {
		err = bad
	}
	return err
}

// parseEnvelope reads a whole message into memory.
func parseEnvelope(data []byte, limits policy.Limits, t asn1.ObjectIdentifier) (*envelopeReader, []byte, error) {
	l := limits.WithDefaults()
	r, err := openEnvelope(bytes.NewReader(data), l, t)
	if err != nil {
		return nil, nil, err
	}
	var content []byte
	if r.content != nil {
		// The content cannot be longer than the message that holds it.
		b := bytes.NewBuffer([]byte{})
		if _, err := io.Copy(b, io.LimitReader(r.content, l.MaxContentSize)); err != nil {
			return nil, nil, err
		}
		if n, err := io.Copy(io.Discard, r.content); err != nil {
			return nil, nil, err
		} else if n > 0 {
			return nil, nil, limited("content size")
		}
		content = b.Bytes()
	}
	return r, content, r.finish()
}

// ParseEnvelopedData reads a whole ContentInfo holding EnvelopedData. It checks
// structure only and decrypts nothing. The zero Limits means the defaults.
func ParseEnvelopedData(data []byte, limits policy.Limits) (*EnvelopedData, error) {
	r, content, err := parseEnvelope(data, limits, OIDEnvelopedData)
	if err != nil {
		return nil, err
	}
	return &EnvelopedData{
		Version: r.version, OriginatorCertificates: r.originatorCertificates, CRLs: r.crls,
		Recipients: r.recipients, ContentType: r.contentType, ContentEncryptionAlgorithm: r.algorithm,
		EncryptedContent: content, UnprotectedAttributes: r.otherAttributes,
	}, nil
}

// ParseAuthEnvelopedData reads a whole ContentInfo holding AuthEnvelopedData.
// It checks structure only: neither the tag nor the authenticated attributes
// are verified. The zero Limits means the defaults.
func ParseAuthEnvelopedData(data []byte, limits policy.Limits) (*AuthEnvelopedData, error) {
	r, content, err := parseEnvelope(data, limits, OIDAuthEnvelopedData)
	if err != nil {
		return nil, err
	}
	return &AuthEnvelopedData{
		Version: r.version, OriginatorCertificates: r.originatorCertificates, CRLs: r.crls,
		Recipients: r.recipients, ContentType: r.contentType, ContentEncryptionAlgorithm: r.algorithm,
		EncryptedContent: content, AuthAttributes: r.authAttributes, MAC: r.mac, UnauthAttributes: r.otherAttributes,
	}, nil
}
