package cms

import (
	"bytes"
	"encoding/asn1"
	"math/big"
	"time"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

// SignedData is a parsed SignedData (RFC 5652 5.1).
type SignedData struct {
	Version          int
	DigestAlgorithms []pkix.AlgorithmIdentifier
	// ContentType is the type of the encapsulated content.
	ContentType asn1.ObjectIdentifier
	// Content is the encapsulated content. It is nil when the content is
	// detached, and when the message was read as a stream.
	Content []byte
	// Detached is true when the message carries no content.
	Detached bool
	// Certificates are the X.509 certificates carried in the message, those
	// that could be read. Carrying a certificate gives it no trust.
	Certificates []*pkix.Certificate
	// OtherCertificates holds the encodings of the other certificate choices
	// and of certificates that could not be read.
	OtherCertificates [][]byte
	// CRLs holds the encoding of each revocation information choice.
	CRLs    [][]byte
	Signers []*SignerInfo
}

// SignerInfo is one signer of a SignedData (RFC 5652 5.3).
type SignerInfo struct {
	Version int
	// Issuer and SerialNumber identify the signer certificate. Issuer is nil
	// when SubjectKeyID is used instead.
	Issuer       *pkix.Name
	SerialNumber *big.Int
	SubjectKeyID []byte

	DigestAlgorithm    pkix.AlgorithmIdentifier
	SignedAttributes   []Attribute
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          []byte
	UnsignedAttributes []Attribute
	// Raw is the whole SignerInfo.
	Raw []byte

	// signedAttrs is the received [0] element, nil when there is none.
	signedAttrs []byte
}

// SignedAttribute returns the values of a signed attribute. Before the message
// is verified they are only claims.
func (s *SignerInfo) SignedAttribute(t asn1.ObjectIdentifier) ([][]byte, bool) {
	return attributeValues(s.SignedAttributes, t)
}

// UnsignedAttribute returns the values of an unsigned attribute. No signature
// covers them.
func (s *SignerInfo) UnsignedAttribute(t asn1.ObjectIdentifier) ([][]byte, bool) {
	return attributeValues(s.UnsignedAttributes, t)
}

// SigningTime returns the signing-time attribute: the signer's own claim,
// which nothing else confirms.
func (s *SignerInfo) SigningTime() (time.Time, bool) {
	v, ok := s.SignedAttribute(OIDAttributeSigningTime)
	if !ok || len(v) != 1 {
		return time.Time{}, false
	}
	e, err := der.Options{}.Decode(v[0])
	if err != nil {
		return time.Time{}, false
	}
	t, err := e.Time()
	return t, err == nil
}

// SignedAttributesDER returns the octets the signature covers when there are
// signed attributes: the received encoding with the SET OF tag in place of the
// implicit [0] (RFC 5652 5.4). It is nil when there are none.
func (s *SignerInfo) SignedAttributesDER() []byte {
	if s.signedAttrs == nil {
		return nil
	}
	b := bytes.Clone(s.signedAttrs)
	b[0] = 0x31
	return b
}

// ParseSignerInfo reads one SignerInfo by itself, as it is kept apart from its
// message or carried in a countersignature attribute. It checks structure only.
// The zero Limits means the defaults. The result aliases data.
func ParseSignerInfo(data []byte, limits policy.Limits) (*SignerInfo, error) {
	l := limits.WithDefaults()
	e, err := derOptions(l).Decode(data)
	if err != nil {
		return nil, err
	}
	return parseSignerInfo(e, l)
}

// ParseSignedData reads a whole ContentInfo holding SignedData. It checks
// structure only and verifies nothing. The zero Limits means the defaults. The
// result aliases data.
func ParseSignedData(data []byte, limits policy.Limits) (*SignedData, error) {
	l := limits.WithDefaults()
	ci, inner, err := parseContentInfo(data, l)
	if err != nil {
		return nil, err
	}
	if !ci.ContentType.Equal(OIDSignedData) {
		return nil, malformed("message: not SignedData")
	}
	bad := malformed("SignedData")
	f, err := members(inner, 6, "SignedData")
	if err != nil {
		return nil, err
	}
	if !inner.IsUniversal(der.TagSequence) || len(f) < 4 || len(f) > 6 {
		return nil, bad
	}
	sd := &SignedData{}
	if err := sd.setVersion(f[0]); err != nil {
		return nil, err
	}
	if err := sd.setDigestAlgorithms(f[1], l); err != nil {
		return nil, err
	}
	enc, err := members(f[2], 2, "encapsulated content")
	if err != nil {
		return nil, err
	}
	if !f[2].IsUniversal(der.TagSequence) || len(enc) < 1 || len(enc) > 2 || !enc[0].IsUniversal(der.TagOID) {
		return nil, malformed("encapsulated content")
	}
	if sd.ContentType, err = enc[0].OID(); err != nil {
		return nil, err
	}
	sd.Detached = len(enc) == 1
	if !sd.Detached {
		if !enc[1].IsContext(0) {
			return nil, malformed("encapsulated content")
		}
		octets, err := enc[1].Explicit()
		if err != nil {
			return nil, err
		}
		if !octets.IsUniversal(der.TagOctetString) {
			return nil, unsupported("content that is not an OCTET STRING")
		}
		if sd.Content, err = octets.OctetString(); err != nil {
			return nil, err
		}
		if int64(len(sd.Content)) > l.MaxContentSize {
			return nil, limited("content size")
		}
		if sd.Content == nil {
			sd.Content = []byte{}
		}
	}
	if err := sd.setTrailer(f[3:], l); err != nil {
		return nil, err
	}
	return sd, nil
}

func (sd *SignedData) setVersion(e der.Element) error {
	if !e.IsUniversal(der.TagInteger) {
		return malformed("version")
	}
	v, err := e.Int64()
	if err != nil || v < 1 || v > 5 {
		return malformed("version")
	}
	sd.Version = int(v)
	return nil
}

func (sd *SignedData) setDigestAlgorithms(e der.Element, l policy.Limits) error {
	if !e.IsUniversal(der.TagSet) {
		return malformed("digest algorithms")
	}
	items, err := counted(e, l.MaxSigners, "digest algorithm")
	if err != nil {
		return err
	}
	for _, it := range items {
		a, err := pkix.ParseAlgorithmIdentifier(it)
		if err != nil {
			return err
		}
		sd.DigestAlgorithms = append(sd.DigestAlgorithms, a)
	}
	return nil
}

// setTrailer reads certificates [0], crls [1] and signerInfos.
func (sd *SignedData) setTrailer(f []der.Element, l policy.Limits) error {
	if len(f) > 0 && f[0].IsContext(0) {
		if err := sd.setCertificates(f[0], l); err != nil {
			return err
		}
		f = f[1:]
	}
	if len(f) > 0 && f[0].IsContext(1) {
		if err := sd.setCRLs(f[0], l); err != nil {
			return err
		}
		f = f[1:]
	}
	if len(f) != 1 {
		return malformed("SignedData")
	}
	return sd.setSigners(f[0], l)
}

func (sd *SignedData) setCertificates(e der.Element, l policy.Limits) error {
	items, err := counted(e, l.MaxCertificates, "certificate")
	if err != nil {
		return err
	}
	for _, it := range items {
		if it.IsUniversal(der.TagSequence) {
			if c, err := pkix.ParseCertificate(it.Raw, nil); err == nil {
				sd.Certificates = append(sd.Certificates, c)
				continue
			}
		}
		sd.OtherCertificates = append(sd.OtherCertificates, it.Raw)
	}
	return nil
}

func (sd *SignedData) setCRLs(e der.Element, l policy.Limits) error {
	items, err := counted(e, l.MaxCertificates, "revocation list")
	if err != nil {
		return err
	}
	for _, it := range items {
		sd.CRLs = append(sd.CRLs, it.Raw)
	}
	return nil
}

func (sd *SignedData) setSigners(e der.Element, l policy.Limits) error {
	if !e.IsUniversal(der.TagSet) {
		return malformed("signer infos")
	}
	items, err := counted(e, l.MaxSigners, "signer")
	if err != nil {
		return err
	}
	for _, it := range items {
		s, err := parseSignerInfo(it, l)
		if err != nil {
			return err
		}
		sd.Signers = append(sd.Signers, s)
	}
	return nil
}

func parseSignerInfo(e der.Element, l policy.Limits) (*SignerInfo, error) {
	bad := malformed("SignerInfo")
	if !e.IsUniversal(der.TagSequence) {
		return nil, bad
	}
	f, err := members(e, 7, "SignerInfo")
	if err != nil {
		return nil, err
	}
	if len(f) < 5 || len(f) > 7 || !f[0].IsUniversal(der.TagInteger) {
		return nil, bad
	}
	s := &SignerInfo{Raw: e.Raw}
	v, err := f[0].Int64()
	if err != nil || v < 0 || v > 5 {
		return nil, bad
	}
	s.Version = int(v)

	switch sid := f[1]; {
	case sid.IsUniversal(der.TagSequence):
		is, err := members(sid, 2, "SignerInfo")
		if err != nil {
			return nil, err
		}
		if len(is) != 2 || !is[1].IsUniversal(der.TagInteger) {
			return nil, bad
		}
		name, err := pkix.ParseName(is[0].Raw)
		if err != nil {
			return nil, err
		}
		s.Issuer = &name
		if s.SerialNumber, err = is[1].BigInt(); err != nil {
			return nil, err
		}
	case sid.IsContext(0) && !sid.Constructed:
		s.SubjectKeyID = sid.Content
	default:
		return nil, bad
	}

	if s.DigestAlgorithm, err = pkix.ParseAlgorithmIdentifier(f[2]); err != nil {
		return nil, err
	}
	i := 3
	if f[i].IsContext(0) {
		if s.SignedAttributes, err = parseAttributes(f[i], l.MaxAttributes); err != nil {
			return nil, err
		}
		if err := checkDERLengths(f[i], l); err != nil {
			return nil, err
		}
		// RFC 5652 5.3: SignedAttributes is SET SIZE (1..MAX).
		if len(s.SignedAttributes) == 0 {
			return nil, malformed("signed attributes: empty")
		}
		s.signedAttrs = f[i].Raw
		i++
	}
	if len(f) < i+2 {
		return nil, bad
	}
	if s.SignatureAlgorithm, err = pkix.ParseAlgorithmIdentifier(f[i]); err != nil {
		return nil, err
	}
	if !f[i+1].IsUniversal(der.TagOctetString) {
		return nil, bad
	}
	if s.Signature, err = f[i+1].OctetString(); err != nil {
		return nil, err
	}
	switch rest := f[i+2:]; {
	case len(rest) == 0:
	case len(rest) == 1 && rest[0].IsContext(1):
		if s.UnsignedAttributes, err = parseAttributes(rest[0], l.MaxAttributes); err != nil {
			return nil, err
		}
	default:
		return nil, bad
	}
	return s, nil
}

// checkDERLengths requires definite, minimal lengths in e and everything
// inside it. RFC 5652 5.3 requires DER for signed attributes even in a BER
// message. The order of set members is taken as the signer wrote it: the
// signature is checked over the received octets, never over a re-encoding.
func checkDERLengths(e der.Element, l policy.Limits) error {
	stack := []der.Element{e}
	for n := 0; len(stack) > 0; {
		e := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		canonical := der.AppendHeader(nil, e.Class, e.Tag, e.Constructed, len(e.Content))
		if e.Indefinite || len(canonical)+len(e.Content) != len(e.Raw) {
			return malformed("signed attributes: not DER")
		}
		if e.Constructed {
			kids, err := counted(e, l.MaxElements-n, "element")
			if err != nil {
				return err
			}
			n += len(kids)
			stack = append(stack, kids...)
		}
	}
	return nil
}
