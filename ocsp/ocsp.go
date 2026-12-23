// Package ocsp handles the messages of the Online Certificate Status Protocol
// (RFC 6960, RFC 9654, RFC 5019): it builds requests, verifies answers and
// answers requests as a responder. It opens no connection; moving the octets
// is the caller's.
//
// The models of the messages are [pkix.OCSPRequest] and [pkix.OCSPResponse].
// Whether an answer may be believed — the responder's authority, the
// signature and the freshness — is decided by [Verify], which shares its rules
// with package validate.
package ocsp

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha1"
	"encoding/asn1"
	"slices"
	"time"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
)

var (
	oidBasic = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}
	oidNonce = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 2}
)

// The most octets of a request a responder reads.
const maxRequestSize = 64 << 10

// NewNonce returns 32 random octets (RFC 9654 2.1).
func NewNonce() []byte {
	b := make([]byte, 32)
	// crypto/rand does not fail on the platforms Go supports.
	if _, err := rand.Read(b); err != nil {
		panic("ocsp: no randomness: " + err.Error())
	}
	return b
}

// RequestOptions adjusts a request. The zero value asks without a nonce,
// unsigned, naming certificates by SHA-1.
type RequestOptions struct {
	// Hash names certificates: SHA-1, the default, which every responder
	// accepts, or SHA-256, SHA-384 or SHA-512.
	Hash crypto.Hash
	// Nonce ties the answer to this request. Pass NewNonce() and give it to
	// Verify to refuse a replayed answer.
	Nonce []byte
	// Key and SignerCertificate sign the request, and Chain travels with
	// it.
	Key               crypto.Signer
	SignerCertificate *pkix.Certificate
	Chain             []*pkix.Certificate
	// Signature adjusts how the request is signed.
	Signature *pkix.SignatureOptions
}

// String does not show the key, so that printing or logging does not leak it.
func (RequestOptions) String() string { return "ocsp.RequestOptions" }

// GoString does the same for %#v.
func (v RequestOptions) GoString() string { return v.String() }

// CreateRequest asks about certificates that issuer issued. It does not check
// that it did.
func CreateRequest(issuer *pkix.Certificate, certificates []*pkix.Certificate, o *RequestOptions) ([]byte, error) {
	var opts RequestOptions
	if o != nil {
		opts = *o
	}
	if opts.Key == nil {
		if opts.SignerCertificate != nil {
			return nil, errs.New(errs.ErrWrongKey, "ocsp: a signer certificate without a signer")
		}
		tbs, err := requestTBS(issuer, certificates, &opts)
		if err != nil {
			return nil, err
		}
		var b der.Builder
		b.Sequence(func(b *der.Builder) { b.Raw(tbs) })
		return b.Bytes()
	}
	p, err := PrepareRequest(issuer, certificates, &opts)
	if err != nil {
		return nil, err
	}
	return p.signWith(opts.Key)
}

// PrepareRequest is the first half of a signed request whose key is elsewhere.
// o.SignerCertificate is required; o.Signer is not used.
func PrepareRequest(issuer *pkix.Certificate, certificates []*pkix.Certificate, o *RequestOptions) (*Prepared, error) {
	if o == nil || o.SignerCertificate == nil {
		return nil, errs.New(errs.ErrWrongKey, "ocsp: signing a request needs the signer's certificate")
	}
	tbs, err := requestTBS(issuer, certificates, o)
	if err != nil {
		return nil, err
	}
	return prepare(kindRequest, tbs, o.SignerCertificate.PublicKey,
		append([]*pkix.Certificate{o.SignerCertificate}, o.Chain...), o.Signature)
}

func requestTBS(issuer *pkix.Certificate, certificates []*pkix.Certificate, o *RequestOptions) ([]byte, error) {
	if issuer == nil || len(certificates) == 0 {
		return nil, errs.New(errs.ErrFormat, "ocsp: no issuer or no certificate to ask about")
	}
	if len(o.Nonce) > 128 {
		return nil, errs.New(errs.ErrLimit, "ocsp: nonce too long")
	}
	h := o.Hash
	if h == 0 {
		h = crypto.SHA1
	}
	var ids [][]byte
	for _, c := range certificates {
		id, err := pkix.NewCertID(h, c, issuer)
		if err != nil {
			return nil, err
		}
		ids = append(ids, id.Raw)
	}
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		// RFC 6960 4.1.2: a signed request names its requestor.
		if c := o.SignerCertificate; c != nil {
			b.Explicit(1, func(b *der.Builder) {
				b.Explicit(4, func(b *der.Builder) { b.Raw(c.Subject.Raw) })
			})
		}
		b.Sequence(func(b *der.Builder) {
			for _, id := range ids {
				b.Sequence(func(b *der.Builder) { b.Raw(id) })
			}
		})
		if len(o.Nonce) > 0 {
			b.Explicit(2, func(b *der.Builder) { nonceExtension(b, o.Nonce) })
		}
	})
	return b.Bytes()
}

// nonceExtension writes Extensions holding the nonce, an OCTET STRING inside
// extnValue (RFC 9654 2.1).
func nonceExtension(b *der.Builder, nonce []byte) {
	var inner der.Builder
	inner.OctetString(nonce)
	value, _ := inner.Bytes()
	b.Sequence(func(b *der.Builder) {
		b.Sequence(func(b *der.Builder) {
			b.OID(oidNonce)
			b.OctetString(value)
		})
	})
}

// VerifyOptions says how an answer is judged.
type VerifyOptions struct {
	// Nonce, when set, must be echoed by the response.
	Nonce []byte
	// Time is the instant of the question; zero means now. The response must
	// be current then, unless DataTime says otherwise, and PastTime,
	// OCSPMaxAge, TrustedResponders and Policy are as in validate.Options.
	Time              time.Time
	DataTime          time.Time
	PastTime          bool
	OCSPMaxAge        time.Duration
	TrustedResponders []*pkix.Certificate
	CRLs              []*pkix.CRL
	Validate          *validate.Options
}

// Verify reads a response and says what it tells about cert, issued by issuer,
// which the caller vouches for: no path is built. The error is nil only when
// an authorised responder's current answer is that the certificate is good.
// Otherwise the returned status is revoked or unknown and the error says why;
// an unknown status must never be taken for good.
//
// A response about the certificate whose signature does not verify under a
// responder otherwise entitled to answer, forged or damaged, is an error
// matching onecrypto.ErrTampered, with an unknown status. Any other unknown
// status, such as that of a stale response or of one about another
// certificate, is an error matching validate.ErrRevocationUnknown.
//
// A good answer with Revocation.ResponderUnchecked set comes from a delegated
// responder whose own revocation status nothing showed. It is given only when
// VerifyOptions.Validate.Revocation is validate.RequireNone; by default such an
// answer is unknown.
func Verify(response []byte, cert, issuer *pkix.Certificate, o *VerifyOptions) (validate.Revocation, error) {
	var none validate.Revocation
	var v VerifyOptions
	if o != nil {
		v = *o
	}
	r, err := pkix.ParseOCSPResponse(response, nil)
	if err != nil {
		return none, err
	}
	// An error status is not signed, so it proves nothing about its sender.
	if r.Status != pkix.OCSPSuccessful || r.Basic == nil {
		return none, errs.New(errs.ErrUnsupported, "ocsp: no basic response: "+r.Status.String())
	}
	if v.Nonce != nil {
		echoed, err := r.Basic.Extensions.Nonce()
		if err != nil || !bytes.Equal(echoed, v.Nonce) {
			return none, errs.New(errs.ErrTampered, "ocsp: the response does not echo the nonce")
		}
	}
	var opts validate.Options
	if v.Validate != nil {
		opts = *v.Validate
	}
	if !v.Time.IsZero() {
		opts.Time = v.Time
	}
	if !v.DataTime.IsZero() {
		opts.DataTime = v.DataTime
	}
	opts.PastTime = opts.PastTime || v.PastTime
	if v.OCSPMaxAge != 0 {
		opts.OCSPMaxAge = v.OCSPMaxAge
	}
	opts.TrustedResponders = slices.Concat(opts.TrustedResponders, v.TrustedResponders)
	opts.CRLs = slices.Concat(opts.CRLs, v.CRLs)
	result, err := validate.CheckOCSP(r.Basic, cert, issuer, &opts)
	if err != nil {
		return none, err
	}
	switch result.Status {
	case validate.RevocationGood:
		return result, nil
	case validate.RevocationRevoked:
		return result, errs.New(errs.ErrPolicy, "ocsp: the certificate is revoked")
	}
	if result.BadSignature {
		return result, errs.New(errs.ErrTampered, "ocsp: the signature of the response does not verify")
	}
	return result, errs.New(validate.ErrRevocationUnknown, "ocsp: the status of the certificate is not established")
}

func keyHash(c *pkix.Certificate) []byte {
	// RFC 6960 4.2.1: the SHA-1 of the public key bits.
	sum := sha1.Sum(c.PublicKey.PublicKey)
	return sum[:]
}
