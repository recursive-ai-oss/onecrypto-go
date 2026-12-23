package ocsp

import (
	"context"
	"crypto"
	"time"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/pkix"
)

// CertificateStatus is what a responder knows about one certificate.
type CertificateStatus struct {
	// Status is good, revoked or unknown.
	Status pkix.OCSPCertStatus
	// RevokedAt is required for a revoked certificate. Reason is written when
	// HasReason.
	RevokedAt time.Time
	Reason    pkix.RevocationReason
	HasReason bool
	// ThisUpdate is when this was known to be true; zero means now.
	// NextUpdate, when not zero, is when newer information will be had.
	ThisUpdate, NextUpdate time.Time
}

// SingleResponse is one answer of a response being written.
type SingleResponse struct {
	// Certificate is the certificate answered about, or nil when CertID names
	// it.
	Certificate *pkix.Certificate
	CertID      pkix.OCSPCertID
	CertificateStatus
}

// ResponseTemplate is what goes into a successful response.
type ResponseTemplate struct {
	// Issuer is the CA of the certificates; Responder signs, and is Issuer
	// itself when nil.
	Issuer, Responder *pkix.Certificate
	// ByName identifies the responder by its subject instead of the hash of
	// its key.
	ByName bool
	// ProducedAt is required.
	ProducedAt time.Time
	// Nonce repeats the request's.
	Nonce     []byte
	Responses []SingleResponse
	// Certificates travel with the response. Nil means the responder's, when
	// it is not the issuer.
	Certificates []*pkix.Certificate
}

// ErrorResponse returns the unsigned answer that says why there is no status.
func ErrorResponse(status pkix.OCSPResponseStatus) ([]byte, error) {
	switch status {
	case pkix.OCSPMalformedRequest, pkix.OCSPInternalError, pkix.OCSPTryLater, pkix.OCSPSigRequired, pkix.OCSPUnauthorized:
	default:
		return nil, errs.New(errs.ErrFormat, "ocsp: not an error status")
	}
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.Primitive(der.ClassUniversal, der.TagEnumerated, []byte{byte(status)})
	})
	return b.Bytes()
}

// CreateResponse signs a successful response. The policy of o refuses weak
// keys and hashes.
func CreateResponse(t *ResponseTemplate, signer crypto.Signer, o *pkix.SignatureOptions) ([]byte, error) {
	p, err := PrepareResponse(t, o)
	if err != nil {
		return nil, err
	}
	return p.signWith(signer)
}

// PrepareResponse is CreateResponse for a key that is elsewhere.
func PrepareResponse(t *ResponseTemplate, o *pkix.SignatureOptions) (*Prepared, error) {
	if t == nil || t.Issuer == nil || t.ProducedAt.IsZero() || len(t.Responses) == 0 {
		return nil, errs.New(errs.ErrFormat, "ocsp: a response needs an issuer, a time and an answer")
	}
	responder := t.Responder
	if responder == nil {
		responder = t.Issuer
	}
	certificates := t.Certificates
	if certificates == nil && string(responder.Raw) != string(t.Issuer.Raw) {
		certificates = []*pkix.Certificate{responder}
	}
	ids := make([]pkix.OCSPCertID, len(t.Responses))
	for i, s := range t.Responses {
		ids[i] = s.CertID
		if s.Certificate != nil {
			id, err := pkix.NewCertID(crypto.SHA1, s.Certificate, t.Issuer)
			if err != nil {
				return nil, err
			}
			ids[i] = id
		}
		switch {
		case len(ids[i].Raw) == 0:
			return nil, errs.New(errs.ErrFormat, "ocsp: an answer names no certificate")
		case s.ThisUpdate.IsZero():
			return nil, errs.New(errs.ErrFormat, "ocsp: an answer needs thisUpdate")
		case s.Status < pkix.OCSPGood || s.Status > pkix.OCSPUnknown:
			return nil, errs.New(errs.ErrFormat, "ocsp: unknown certificate status")
		case s.Status == pkix.OCSPRevoked && s.RevokedAt.IsZero():
			return nil, errs.New(errs.ErrFormat, "ocsp: a revoked certificate needs the time")
		}
	}
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		if t.ByName {
			b.Explicit(1, func(b *der.Builder) { b.Raw(responder.Subject.Raw) })
		} else {
			b.Explicit(2, func(b *der.Builder) { b.OctetString(keyHash(responder)) })
		}
		generalizedTime(b, t.ProducedAt)
		b.Sequence(func(b *der.Builder) {
			for i, s := range t.Responses {
				b.Sequence(func(b *der.Builder) {
					b.Raw(ids[i].Raw)
					certStatus(b, s.CertificateStatus)
					generalizedTime(b, s.ThisUpdate)
					if !s.NextUpdate.IsZero() {
						b.Explicit(0, func(b *der.Builder) { generalizedTime(b, s.NextUpdate) })
					}
				})
			}
		})
		if len(t.Nonce) > 0 {
			b.Explicit(1, func(b *der.Builder) { nonceExtension(b, t.Nonce) })
		}
	})
	tbs, err := b.Bytes()
	if err != nil {
		return nil, err
	}
	return prepare(kindResponse, tbs, responder.PublicKey, certificates, o)
}

// generalizedTime writes the only time form of OCSP, whole seconds in UTC.
func generalizedTime(b *der.Builder, t time.Time) {
	b.Primitive(der.ClassUniversal, der.TagGeneralizedTime, []byte(t.UTC().Format("20060102150405Z")))
}

// certStatus writes the implicitly tagged CHOICE.
func certStatus(b *der.Builder, s CertificateStatus) {
	if s.Status != pkix.OCSPRevoked {
		b.Primitive(der.ClassContext, uint32(s.Status), nil)
		return
	}
	b.Constructed(der.ClassContext, 1, func(b *der.Builder) {
		generalizedTime(b, s.RevokedAt)
		if s.HasReason {
			b.Explicit(0, func(b *der.Builder) {
				b.Primitive(der.ClassUniversal, der.TagEnumerated, []byte{byte(s.Reason)})
			})
		}
	})
}

// Responder answers requests about the certificates of one CA. It is safe for
// concurrent use if its Signer and functions are.
type Responder struct {
	// Issuer is the CA answered for.
	Issuer *pkix.Certificate
	// Certificate signs the answers: nil for the CA itself, or a certificate
	// the CA issued with the OCSP signing purpose (RFC 6960 4.2.2.2).
	Certificate *pkix.Certificate
	Signer      crypto.Signer
	// Status looks a certificate up by its identifier. A nil result with a nil
	// error means unknown. Nil Status answers unknown for everything.
	Status func(ctx context.Context, id pkix.OCSPCertID) (*CertificateStatus, error)
	// ByName identifies the responder by name.
	ByName bool
	// RequireSigned refuses unsigned requests. It does not verify the
	// signature: that, and matching the requestor, is Authorize's work.
	RequireSigned bool
	// Authorize, when set, decides who is answered.
	Authorize func(ctx context.Context, request *pkix.OCSPRequest) (bool, error)
	// MaxRequests is the most certificates one request may ask about. Default
	// 16.
	MaxRequests int
	// Stored returns a response made earlier with Preproduce for the
	// certificate, or nil. It is served to requests for one certificate
	// without a nonce while it is current (RFC 5019 2.2.2).
	Stored func(ctx context.Context, id pkix.OCSPCertID) []byte
	// Signature adjusts how answers are signed.
	Signature *pkix.SignatureOptions
}

// String does not show the key, so that printing or logging does not leak it.
func (Responder) String() string { return "ocsp.Responder" }

// GoString does the same for %#v.
func (v Responder) GoString() string { return v.String() }

// Respond answers one request as at now; zero means the present. The response
// is always one to send, an error response for a request that cannot be
// served. The error says, for the host's log, what went wrong on this side.
func (r *Responder) Respond(ctx context.Context, request []byte, now time.Time) ([]byte, error) {
	immediate, p, err := r.Prepare(ctx, request, now)
	if p == nil {
		return immediate, err
	}
	out, err := p.signWith(r.Signer)
	if err != nil {
		out, _ = ErrorResponse(pkix.OCSPInternalError)
	}
	return out, err
}

// Prepare is Respond for a key that is elsewhere: it returns either a response
// to send as it is, or the state to sign.
func (r *Responder) Prepare(ctx context.Context, request []byte, now time.Time) (response []byte, p *Prepared, err error) {
	if now.IsZero() {
		now = time.Now()
	}
	refuse := func(status pkix.OCSPResponseStatus, cause error) ([]byte, *Prepared, error) {
		out, _ := ErrorResponse(status)
		return out, nil, cause
	}
	if len(request) > maxRequestSize {
		return refuse(pkix.OCSPMalformedRequest, nil)
	}
	q, err := pkix.ParseOCSPRequest(request, nil)
	if err != nil {
		return refuse(pkix.OCSPMalformedRequest, nil)
	}
	limit := r.MaxRequests
	if limit <= 0 {
		limit = 16
	}
	if len(q.Requests) == 0 || len(q.Requests) > limit {
		return refuse(pkix.OCSPMalformedRequest, nil)
	}
	nonce, err := q.Extensions.Nonce()
	// RFC 9654 2.1 lets a client send up to 128 octets; 32 are what it asks
	// for and all that is echoed.
	if err != nil || nonce != nil && (len(nonce) < 1 || len(nonce) > 32) {
		return refuse(pkix.OCSPMalformedRequest, nil)
	}
	if r.RequireSigned && q.Signature == nil {
		return refuse(pkix.OCSPSigRequired, nil)
	}
	if r.Authorize != nil {
		ok, err := r.Authorize(ctx, q)
		if err != nil {
			return refuse(pkix.OCSPInternalError, err)
		}
		if !ok {
			return refuse(pkix.OCSPUnauthorized, nil)
		}
	}
	if err := r.usable(now); err != nil {
		return refuse(pkix.OCSPInternalError, err)
	}
	ours := make([]bool, len(q.Requests))
	any := false
	for i, s := range q.Requests {
		ours[i] = r.serves(s.CertID)
		any = any || ours[i]
	}
	// RFC 6960 2.3 and RFC 5019 2.2.3.
	if !any {
		return refuse(pkix.OCSPUnauthorized, nil)
	}
	if r.Stored != nil && nonce == nil && len(q.Requests) == 1 {
		if stored := r.Stored(ctx, q.Requests[0].CertID); stored != nil && r.current(stored, q.Requests[0].CertID, now) {
			return stored, nil, nil
		}
	}
	t := &ResponseTemplate{
		Issuer: r.Issuer, Responder: r.Certificate, ByName: r.ByName, ProducedAt: now, Nonce: nonce,
	}
	for i, s := range q.Requests {
		status := CertificateStatus{Status: pkix.OCSPUnknown, ThisUpdate: now}
		if ours[i] && r.Status != nil {
			found, err := r.Status(ctx, s.CertID)
			if err != nil {
				return refuse(pkix.OCSPInternalError, err)
			}
			if found != nil {
				status = *found
				if status.ThisUpdate.IsZero() {
					status.ThisUpdate = now
				}
			}
		}
		switch {
		case !status.NextUpdate.IsZero() && !status.NextUpdate.After(now):
			return refuse(pkix.OCSPTryLater, errs.New(errs.ErrPolicy, "ocsp: the status source is out of date"))
		case status.ThisUpdate.After(now):
			return refuse(pkix.OCSPInternalError, errs.New(errs.ErrPolicy, "ocsp: the status is dated in the future"))
		}
		t.Responses = append(t.Responses, SingleResponse{CertID: s.CertID, CertificateStatus: status})
	}
	p, err = PrepareResponse(t, r.Signature)
	if err != nil {
		return refuse(pkix.OCSPInternalError, err)
	}
	return nil, p, nil
}

// Preproduce signs, as at now, a response without a nonce about one
// certificate, to be stored and returned by Stored.
func (r *Responder) Preproduce(ctx context.Context, certificate *pkix.Certificate, now time.Time) ([]byte, error) {
	request, err := CreateRequest(r.Issuer, []*pkix.Certificate{certificate}, nil)
	if err != nil {
		return nil, err
	}
	// The stored answer is made fresh, for the responder's own question.
	own := *r
	own.Stored, own.Authorize, own.RequireSigned = nil, nil, false
	response, err := own.Respond(ctx, request, now)
	if err != nil {
		return nil, err
	}
	parsed, err := pkix.ParseOCSPResponse(response, nil)
	if err != nil || parsed.Status != pkix.OCSPSuccessful {
		return nil, errs.New(errs.ErrPolicy, "ocsp: no response could be made")
	}
	return response, nil
}

// usable checks the responder's own configuration.
func (r *Responder) usable(now time.Time) error {
	bad := func(why string) error { return errs.New(errs.ErrPolicy, "ocsp: "+why) }
	if r.Issuer == nil {
		return bad("the responder has no issuer")
	}
	c := r.Certificate
	if c == nil {
		c = r.Issuer
	}
	if now.Before(c.NotBefore) || now.After(c.NotAfter) {
		return bad("the responder certificate is not valid now")
	}
	if string(c.Raw) == string(r.Issuer.Raw) {
		return nil
	}
	purposes, err := c.Extensions.ExtendedKeyUsage()
	if err != nil || !c.Issuer.Match(r.Issuer.Subject) {
		return bad("the responder certificate is not one the issuer delegated to")
	}
	for _, p := range purposes {
		if p.String() == "1.3.6.1.5.5.7.3.9" {
			if _, err := c.VerifySignature(r.Issuer.PublicKey, nil); err != nil {
				return err
			}
			return nil
		}
	}
	return bad("the responder certificate may not sign OCSP responses")
}

// serves reports whether the identifier names a certificate of the issuer.
func (r *Responder) serves(id pkix.OCSPCertID) bool {
	return id.SerialNumber != nil && id.Matches(&pkix.Certificate{Issuer: r.Issuer.Subject, SerialNumber: id.SerialNumber}, r.Issuer)
}

// current reports whether a stored response still answers for the certificate.
func (r *Responder) current(response []byte, id pkix.OCSPCertID, now time.Time) bool {
	parsed, err := pkix.ParseOCSPResponse(response, nil)
	if err != nil || parsed.Basic == nil {
		return false
	}
	c := r.Certificate
	if c == nil {
		c = r.Issuer
	}
	if _, err := parsed.Basic.VerifySignature(c.PublicKey, nil); err != nil {
		return false
	}
	for _, s := range parsed.Basic.Responses {
		if string(s.CertID.Raw) == string(id.Raw) {
			return !s.ThisUpdate.After(now) && s.NextUpdate.After(now)
		}
	}
	return false
}
