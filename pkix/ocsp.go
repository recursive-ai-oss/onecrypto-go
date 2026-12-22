package pkix

import (
	"bytes"
	"crypto"
	"encoding/asn1"
	"math/big"
	"strconv"
	"time"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
)

// The models of OCSP (RFC 6960). Parsing checks structure only: the signature,
// the authority of the responder, the times and the nonce are for the caller.

// OCSPCertID names a certificate by hashes of its issuer and its serial number
// (RFC 6960 4.1.1).
type OCSPCertID struct {
	// Raw is the received encoding.
	Raw            []byte
	HashAlgorithm  AlgorithmIdentifier
	IssuerNameHash []byte
	IssuerKeyHash  []byte
	SerialNumber   *big.Int
}

// The hashes a certificate identifier may use.
var certIDHashes = []struct {
	hash crypto.Hash
	oid  asn1.ObjectIdentifier
}{
	{crypto.SHA1, asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}},
	{crypto.SHA256, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}},
	{crypto.SHA384, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}},
	{crypto.SHA512, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}},
}

// NewCertID returns the identifier of cert, issued by issuer, under h: SHA-1,
// which every responder accepts (RFC 6960 4.3), or SHA-256, SHA-384 or
// SHA-512. It does not check that issuer did issue cert.
func NewCertID(h crypto.Hash, cert, issuer *Certificate) (OCSPCertID, error) {
	if cert == nil || issuer == nil {
		return OCSPCertID{}, malformed("certificate (nil)")
	}
	for _, c := range certIDHashes {
		if c.hash != h {
			continue
		}
		var b der.Builder
		b.Sequence(func(b *der.Builder) {
			b.Sequence(func(b *der.Builder) {
				b.OID(c.oid)
				b.Null()
			})
			b.OctetString(digest(h, cert.Issuer.Raw))
			b.OctetString(digest(h, issuer.PublicKey.PublicKey))
			b.BigInt(cert.SerialNumber)
		})
		raw, err := b.Bytes()
		if err != nil {
			return OCSPCertID{}, errs.Wrap(errs.ErrFormat, "pkix: certificate identifier", err)
		}
		e, err := decode(raw, "certificate identifier")
		if err != nil {
			return OCSPCertID{}, err
		}
		return certIDOf(e)
	}
	return OCSPCertID{}, errs.New(errs.ErrUnsupported, "pkix: hash not usable in a certificate identifier")
}

func digest(h crypto.Hash, data []byte) []byte {
	w := h.New()
	w.Write(data)
	return w.Sum(nil)
}

// Hash returns the hash of the identifier, or 0 for one [NewCertID] does not
// take.
func (id OCSPCertID) Hash() crypto.Hash {
	for _, c := range certIDHashes {
		if c.oid.Equal(id.HashAlgorithm.Algorithm) && id.HashAlgorithm.HasNullOrNoParameters() {
			return c.hash
		}
	}
	return 0
}

// Matches reports whether the identifier names cert as issued by issuer.
func (id OCSPCertID) Matches(cert, issuer *Certificate) bool {
	h := id.Hash()
	if h == 0 || cert == nil || issuer == nil || id.SerialNumber == nil {
		return false
	}
	return id.SerialNumber.Cmp(cert.SerialNumber) == 0 &&
		bytes.Equal(id.IssuerNameHash, digest(h, cert.Issuer.Raw)) &&
		bytes.Equal(id.IssuerKeyHash, digest(h, issuer.PublicKey.PublicKey))
}

func certIDOf(e der.Element) (OCSPCertID, error) {
	const what = "certificate identifier"
	id := OCSPCertID{Raw: e.Raw}
	f, err := sequence(e, 4, 4, what)
	if err != nil {
		return OCSPCertID{}, err
	}
	if id.HashAlgorithm, err = ParseAlgorithmIdentifier(f[0]); err != nil {
		return OCSPCertID{}, err
	}
	if id.IssuerNameHash, err = octetsOf(f[1], what); err != nil {
		return OCSPCertID{}, err
	}
	if id.IssuerKeyHash, err = octetsOf(f[2], what); err != nil {
		return OCSPCertID{}, err
	}
	if !f[3].IsUniversal(der.TagInteger) {
		return OCSPCertID{}, malformed(what)
	}
	if id.SerialNumber, err = f[3].BigInt(); err != nil {
		return OCSPCertID{}, derError(what, err)
	}
	return id, nil
}

func octetsOf(e der.Element, what string) ([]byte, error) {
	if !e.IsUniversal(der.TagOctetString) {
		return nil, malformed(what)
	}
	v, err := e.OctetString()
	if err != nil {
		return nil, derError(what, err)
	}
	return v, nil
}

// OCSPSingleRequest is one question of a request.
type OCSPSingleRequest struct {
	CertID     OCSPCertID
	Extensions Extensions
}

// OCSPRequest is an OCSP request (RFC 6960 4.1).
type OCSPRequest struct {
	// Raw is the whole request and RawTBS the tbsRequest, both as received.
	Raw, RawTBS []byte
	Version     int
	// RequestorName is nil when absent.
	RequestorName *GeneralName
	Requests      []OCSPSingleRequest
	Extensions    Extensions
	// Signature is nil for an unsigned request, and then so are the algorithm
	// and the certificates.
	SignatureAlgorithm AlgorithmIdentifier
	Signature          []byte
	Certificates       []*Certificate
}

// ParseOCSPRequest reads one request with the default limits.
func ParseOCSPRequest(data []byte) (*OCSPRequest, error) {
	return ParseOptions{}.ParseOCSPRequest(data)
}

// ParseOCSPRequest reads one request. The result aliases a copy of data.
func (o ParseOptions) ParseOCSPRequest(data []byte) (*OCSPRequest, error) {
	const what = "OCSP request"
	o = o.withDefaults()
	e, err := decodeCopy(data, o.MaxSize, what)
	if err != nil {
		return nil, err
	}
	top, err := sequence(e, 1, 2, what)
	if err != nil {
		return nil, err
	}
	r := &OCSPRequest{Raw: e.Raw, RawTBS: top[0].Raw, Version: 1}
	f, err := sequence(top[0], 1, 4, what)
	if err != nil {
		return nil, err
	}
	if len(f) > 0 && f[0].IsContext(0) {
		if err := versionOne(f[0]); err != nil {
			return nil, err
		}
		f = f[1:]
	}
	if len(f) > 0 && f[0].IsContext(1) {
		v, err := f[0].Explicit()
		if err != nil {
			return nil, derError(what, err)
		}
		g, err := generalNameOf(v)
		if err != nil {
			return nil, err
		}
		r.RequestorName, f = &g, f[1:]
	}
	if len(f) == 0 {
		return nil, malformed(what)
	}
	list, err := sequence(f[0], 0, o.MaxListEntries, what)
	if err != nil {
		return nil, err
	}
	for _, item := range list {
		g, err := sequence(item, 1, 2, what)
		if err != nil {
			return nil, err
		}
		var q OCSPSingleRequest
		if q.CertID, err = certIDOf(g[0]); err != nil {
			return nil, err
		}
		if len(g) == 2 {
			if !g[1].IsContext(0) {
				return nil, malformed(what)
			}
			if q.Extensions, err = o.wrappedExtensions(g[1]); err != nil {
				return nil, err
			}
		}
		r.Requests = append(r.Requests, q)
	}
	f = f[1:]
	if len(f) > 0 && f[0].IsContext(2) {
		if r.Extensions, err = o.wrappedExtensions(f[0]); err != nil {
			return nil, err
		}
		f = f[1:]
	}
	if len(f) != 0 {
		return nil, malformed(what)
	}
	if len(top) == 2 {
		if !top[1].IsContext(0) {
			return nil, malformed(what)
		}
		s, err := top[1].Explicit()
		if err != nil {
			return nil, derError(what, err)
		}
		g, err := sequence(s, 2, 3, what)
		if err != nil {
			return nil, err
		}
		if r.SignatureAlgorithm, err = ParseAlgorithmIdentifier(g[0]); err != nil {
			return nil, err
		}
		if r.Signature, err = signatureBits(g[1], what); err != nil {
			return nil, err
		}
		if len(g) == 3 {
			if r.Certificates, err = o.certificateList(g[2]); err != nil {
				return nil, err
			}
		}
	}
	return r, nil
}

// versionOne reads an explicit version field, which can only say v1.
func versionOne(e der.Element) error {
	v, err := e.Explicit()
	if err != nil {
		return derError("version", err)
	}
	if !v.IsUniversal(der.TagInteger) {
		return malformed("version")
	}
	if n, err := v.Int64(); err != nil || n != 0 {
		return errs.New(errs.ErrUnsupported, "pkix: OCSP version not supported")
	}
	return nil
}

// certificateList reads the [0] EXPLICIT SEQUENCE OF Certificate of a signed
// OCSP message.
func (o ParseOptions) certificateList(wrapper der.Element) ([]*Certificate, error) {
	const what = "OCSP certificates"
	if !wrapper.IsContext(0) {
		return nil, malformed(what)
	}
	s, err := wrapper.Explicit()
	if err != nil {
		return nil, derError(what, err)
	}
	list, err := sequence(s, 0, o.MaxCertificates, what)
	if err != nil {
		return nil, err
	}
	var out []*Certificate
	for _, item := range list {
		c, err := o.ParseCertificate(item.Raw)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// OCSPResponseStatus says whether the responder answered (RFC 6960 4.2.1).
type OCSPResponseStatus int

// The response statuses. The value 4 is not used.
const (
	OCSPSuccessful       OCSPResponseStatus = 0
	OCSPMalformedRequest OCSPResponseStatus = 1
	OCSPInternalError    OCSPResponseStatus = 2
	OCSPTryLater         OCSPResponseStatus = 3
	OCSPSigRequired      OCSPResponseStatus = 5
	OCSPUnauthorized     OCSPResponseStatus = 6
)

var ocspStatusNames = [...]string{"successful", "malformedRequest", "internalError", "tryLater", "", "sigRequired",
	"unauthorized"}

// String returns the name of RFC 6960, or the number of an unassigned value.
func (s OCSPResponseStatus) String() string {
	if s >= 0 && int(s) < len(ocspStatusNames) && ocspStatusNames[s] != "" {
		return ocspStatusNames[s]
	}
	return strconv.Itoa(int(s))
}

// OCSPResponse is an OCSP response (RFC 6960 4.2). Only the content of Basic is
// signed; Status is not, so an error status proves nothing about its sender.
type OCSPResponse struct {
	// Raw is the received encoding.
	Raw    []byte
	Status OCSPResponseStatus
	// ResponseType and Response are set for a successful response.
	ResponseType asn1.ObjectIdentifier
	Response     []byte
	// Basic is the decoded Response when it is of the basic type, and
	// otherwise nil.
	Basic *OCSPBasicResponse
}

// ParseOCSPResponse reads one response with the default limits.
func ParseOCSPResponse(data []byte) (*OCSPResponse, error) {
	return ParseOptions{}.ParseOCSPResponse(data)
}

// ParseOCSPResponse reads one response. The result aliases a copy of data.
func (o ParseOptions) ParseOCSPResponse(data []byte) (*OCSPResponse, error) {
	const what = "OCSP response"
	o = o.withDefaults()
	e, err := decodeCopy(data, o.MaxSize, what)
	if err != nil {
		return nil, err
	}
	f, err := sequence(e, 1, 2, what)
	if err != nil {
		return nil, err
	}
	if !f[0].IsUniversal(der.TagEnumerated) {
		return nil, malformed(what)
	}
	n, err := f[0].Int64()
	if err != nil || n < 0 || n >= int64(len(ocspStatusNames)) || ocspStatusNames[n] == "" {
		return nil, malformed(what + " status")
	}
	r := &OCSPResponse{Raw: e.Raw, Status: OCSPResponseStatus(n)}
	// RFC 6960 4.2.1: the response bytes go with success and only with it.
	if (r.Status == OCSPSuccessful) != (len(f) == 2) {
		return nil, malformed(what)
	}
	if len(f) == 1 {
		return r, nil
	}
	if !f[1].IsContext(0) {
		return nil, malformed(what)
	}
	s, err := f[1].Explicit()
	if err != nil {
		return nil, derError(what, err)
	}
	g, err := sequence(s, 2, 2, what)
	if err != nil {
		return nil, err
	}
	if r.ResponseType, err = oidOf(g[0]); err != nil {
		return nil, malformed(what)
	}
	if r.Response, err = octetsOf(g[1], what); err != nil {
		return nil, err
	}
	if r.ResponseType.Equal(oidOCSPBasic) {
		if r.Basic, err = o.ParseOCSPBasicResponse(r.Response); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// OCSPCertStatus is the responder's answer about one certificate.
type OCSPCertStatus int

// The certificate statuses. The values are the context tags of the encoding.
// Unknown means the responder does not know the certificate; never treat it as
// good.
const (
	OCSPGood OCSPCertStatus = iota
	OCSPRevoked
	OCSPUnknown
)

// String returns "good", "revoked" or "unknown".
func (s OCSPCertStatus) String() string {
	switch s {
	case OCSPGood:
		return "good"
	case OCSPRevoked:
		return "revoked"
	}
	return "unknown"
}

// OCSPSingleResponse is one answer of a response.
type OCSPSingleResponse struct {
	CertID OCSPCertID
	Status OCSPCertStatus
	// RevokedAt is set for a revoked certificate; Reason when HasReason.
	RevokedAt  time.Time
	Reason     RevocationReason
	HasReason  bool
	ThisUpdate time.Time
	// NextUpdate is zero when the response has none.
	NextUpdate time.Time
	Extensions Extensions
}

// OCSPBasicResponse is the BasicOCSPResponse of RFC 6960 4.2.1.
type OCSPBasicResponse struct {
	// Raw is the whole structure and RawTBS the tbsResponseData, both as
	// received.
	Raw, RawTBS []byte
	Version     int
	// The responder is named by ResponderName or, when that is nil, by
	// ResponderKeyHash, the SHA-1 of its public key bits.
	ResponderName      *Name
	ResponderKeyHash   []byte
	ProducedAt         time.Time
	Responses          []OCSPSingleResponse
	Extensions         Extensions
	SignatureAlgorithm AlgorithmIdentifier
	Signature          []byte
	Certificates       []*Certificate
}

// ParseOCSPBasicResponse reads a BasicOCSPResponse, the form that signature
// formats embed, with the default limits.
func ParseOCSPBasicResponse(data []byte) (*OCSPBasicResponse, error) {
	return ParseOptions{}.ParseOCSPBasicResponse(data)
}

// ParseOCSPBasicResponse reads a BasicOCSPResponse. The result aliases a copy
// of data.
func (o ParseOptions) ParseOCSPBasicResponse(data []byte) (*OCSPBasicResponse, error) {
	const what = "basic OCSP response"
	o = o.withDefaults()
	e, err := decodeCopy(data, o.MaxSize, what)
	if err != nil {
		return nil, err
	}
	top, err := sequence(e, 3, 4, what)
	if err != nil {
		return nil, err
	}
	r := &OCSPBasicResponse{Raw: e.Raw, RawTBS: top[0].Raw, Version: 1}
	if r.SignatureAlgorithm, err = ParseAlgorithmIdentifier(top[1]); err != nil {
		return nil, err
	}
	if r.Signature, err = signatureBits(top[2], what); err != nil {
		return nil, err
	}
	if len(top) == 4 {
		if r.Certificates, err = o.certificateList(top[3]); err != nil {
			return nil, err
		}
	}
	f, err := sequence(top[0], 3, 5, what)
	if err != nil {
		return nil, err
	}
	if f[0].IsContext(0) {
		if err := versionOne(f[0]); err != nil {
			return nil, err
		}
		f = f[1:]
	}
	if len(f) < 3 || f[0].Class != der.ClassContext {
		return nil, malformed(what)
	}
	id, err := f[0].Explicit()
	if err != nil {
		return nil, derError(what, err)
	}
	switch f[0].Tag {
	case 1:
		n, err := o.name(id)
		if err != nil {
			return nil, err
		}
		r.ResponderName = &n
	case 2:
		if r.ResponderKeyHash, err = octetsOf(id, what); err != nil {
			return nil, err
		}
	default:
		return nil, malformed(what)
	}
	if r.ProducedAt, err = generalizedTime(f[1], what); err != nil {
		return nil, err
	}
	list, err := sequence(f[2], 0, o.MaxListEntries, what)
	if err != nil {
		return nil, err
	}
	for _, item := range list {
		s, err := o.singleResponse(item)
		if err != nil {
			return nil, err
		}
		r.Responses = append(r.Responses, s)
	}
	f = f[3:]
	if len(f) > 0 && f[0].IsContext(1) {
		if r.Extensions, err = o.wrappedExtensions(f[0]); err != nil {
			return nil, err
		}
		f = f[1:]
	}
	if len(f) != 0 {
		return nil, malformed(what)
	}
	return r, nil
}

func (o ParseOptions) singleResponse(e der.Element) (OCSPSingleResponse, error) {
	const what = "OCSP single response"
	var out, none OCSPSingleResponse
	f, err := sequence(e, 3, 5, what)
	if err != nil {
		return none, err
	}
	if out.CertID, err = certIDOf(f[0]); err != nil {
		return none, err
	}
	// certStatus is implicitly tagged.
	status := f[1]
	if status.Class != der.ClassContext || status.Tag > 2 {
		return none, malformed(what)
	}
	out.Status = OCSPCertStatus(status.Tag)
	switch out.Status {
	case OCSPGood, OCSPUnknown:
		if status.Constructed || len(status.Content) != 0 {
			return none, malformed(what)
		}
	case OCSPRevoked:
		g, err := fields(status, 2, what)
		if err != nil || len(g) == 0 {
			return none, malformed(what)
		}
		if out.RevokedAt, err = generalizedTime(g[0], what); err != nil {
			return none, err
		}
		if len(g) == 2 {
			if !g[1].IsContext(0) {
				return none, malformed(what)
			}
			v, err := g[1].Explicit()
			if err != nil {
				return none, derError(what, err)
			}
			if out.Reason, err = reasonOf(v); err != nil {
				return none, err
			}
			out.HasReason = true
		}
	}
	if out.ThisUpdate, err = generalizedTime(f[2], what); err != nil {
		return none, err
	}
	err = tagged(f[3:], what, func(e der.Element) error {
		switch e.Tag {
		case 0:
			v, err := e.Explicit()
			if err != nil {
				return derError(what, err)
			}
			out.NextUpdate, err = generalizedTime(v, what)
			return err
		case 1:
			out.Extensions, err = o.wrappedExtensions(e)
			return err
		}
		return malformed(what)
	})
	if err != nil {
		return none, err
	}
	return out, nil
}

// VerifySignature checks the signature of the response under the responder's
// key. It does not establish that the key belongs to a responder authorised for
// the certificates (RFC 6960 4.2.2.2), nor that the answers are current.
func (r *OCSPBasicResponse) VerifySignature(responder PublicKeyInfo, opts *VerifyOptions) (SignatureInfo, error) {
	return responder.Verify(r.SignatureAlgorithm, r.RawTBS, r.Signature, opts)
}

// VerifySignature checks the signature of a signed request.
func (r *OCSPRequest) VerifySignature(requestor PublicKeyInfo, opts *VerifyOptions) (SignatureInfo, error) {
	if r.Signature == nil {
		return SignatureInfo{}, errs.New(errs.ErrTampered, "pkix: the request is not signed")
	}
	return requestor.Verify(r.SignatureAlgorithm, r.RawTBS, r.Signature, opts)
}

// NamesResponder reports whether the response names c as its responder, by
// subject or by the SHA-1 hash of its public key bits (RFC 6960 4.2.1). The
// name is a claim: check the signature and the certificate's authority.
func (r *OCSPBasicResponse) NamesResponder(c *Certificate) bool {
	if c == nil {
		return false
	}
	if r.ResponderName != nil {
		return r.ResponderName.Match(c.Subject)
	}
	return bytes.Equal(r.ResponderKeyHash, digest(crypto.SHA1, c.PublicKey.PublicKey))
}
