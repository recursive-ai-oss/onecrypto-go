// Package cms reads and writes Cryptographic Message Syntax (RFC 5652) and
// S/MIME (RFC 8551) structures: signed, enveloped, authenticated-enveloped and
// compressed data.
//
// SignedData can be written, read and verified ([Sign], [Verify]).
// EnvelopedData and AuthEnvelopedData can be written, read and decrypted
// ([Encrypt], [Decrypt]), to RSA, elliptic-curve, ML-KEM, composite ML-KEM,
// shared-key and password recipients, as can EncryptedData ([EncryptData]).
// AuthenticatedData ([Authenticate]), DigestedData ([Digest]) and
// CompressedData ([Compress]) can be written and read.
//
// # Decrypting
//
// Once a recipient matched a key, a wrong key and altered data give one and the
// same error, onecrypto.ErrDecryption. Only AuthEnvelopedData (AES-GCM and
// AES-CCM) shows that content was not altered; EnvelopedData (CBC) does not. Triple DES and
// RC2 are read only when asked for, and never written.
//
// # Signing
//
// [Sign], [SignBytes], [Prepare] and [Countersign] write RSA (PKCS #1 v1.5 and
// PSS), ECDSA (NIST and Brainpool curves), Ed25519, Ed448, ML-DSA, SLH-DSA,
// composite ML-DSA, HSS and XMSS signatures with SHA-2, SHA-3 or SHAKE digests,
// never SHA-1 or MD5. Every signature carries the content type, the message
// digest, the signing time, the signing certificate (RFC 5035) and the
// algorithms (RFC 6211) as signed attributes, unless the signer or the options
// say otherwise. HSS and XMSS keys use up a part of themselves for every
// signature; see packages lms and xmss. The composite forms follow
// Internet-Drafts and may change.
//
// # Input and output
//
// Input may be DER or BER, including indefinite lengths and constructed
// strings. It is the binary structure: decode PEM or MIME transfer encodings
// first. The functions that take an io.Writer and io.Readers do not hold the
// content in memory, except where their documentation says so; the functions
// ending in Bytes work on whole messages.
//
// # Verifying
//
// Two questions are answered separately: is each signature sound, and is each
// signer's certificate trusted. [Verify] and its siblings return a nil error
// only when every signature is sound and every signer chains to one of
// [VerifyOptions].Roots. Set [VerifyOptions].SignatureOnly to ask the first
// question alone. Revocation is
// judged from the lists and responses given or carried, and by default a signer
// whose status they do not settle is not trusted. The error then matches
// validate.ErrRevocationUnknown, which it never does when something else is
// wrong, so the result can be shown as signed but not checked;
// [VerifyOptions].AllowUnknownRevocation accepts such a signer.
//
// Signatures with MD5 are refused unless the policy allows them
// ([policy.Policy.AllowExistingMD5]); SHA-1 is accepted and flagged. A
// signature made directly over content that is itself a set of signed
// attributes is refused, since it may be another message's signature (rule
// "stripped-attributes"). Countersignatures are judged and reported with the
// signer they countersign, and do not affect the error.
package cms

import (
	"encoding/asn1"
	"errors"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/pkix/validate"
	"recursiveai.org/go/onecrypto/policy"
)

// Content types (RFC 5652, RFC 5083, RFC 3274, RFC 3161).
var (
	OIDData              = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	OIDSignedData        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	OIDEnvelopedData     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 3}
	OIDDigestedData      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 5}
	OIDEncryptedData     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 6}
	OIDAuthenticatedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 2}
	OIDTSTInfo           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
	OIDCompressedData    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 9}
	OIDAuthEnvelopedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 23}
)

// Attribute types (RFC 5652 11, RFC 5035, RFC 6211, RFC 8551).
var (
	OIDAttributeContentType          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	OIDAttributeMessageDigest        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	OIDAttributeSigningTime          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 5}
	OIDAttributeCountersignature     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 6}
	OIDAttributeSMIMECapabilities    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 15}
	OIDAttributeSigningCertificate   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 12}
	OIDAttributeSigningCertificateV2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}
	OIDAttributeEncryptionKeyPref    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 11}
	OIDAttributeAlgorithmProtection  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 52}
)

// Attribute is a signed, unsigned, authenticated or unprotected attribute
// (RFC 5652 5.3).
type Attribute struct {
	Type asn1.ObjectIdentifier
	// Values holds the complete encoding of each value.
	Values [][]byte
}

// attributeValues returns the values of the first attribute of the type.
func attributeValues(attrs []Attribute, t asn1.ObjectIdentifier) ([][]byte, bool) {
	for _, a := range attrs {
		if a.Type.Equal(t) {
			return a.Values, true
		}
	}
	return nil, false
}

var (
	// ErrNoSigners is returned by verification of a SignedData without any
	// signer, such as a certificates-only message. Nothing was verified. It
	// matches onecrypto.ErrFormat: the message is not one that can be verified.
	ErrNoSigners = errs.New(errs.ErrFormat, "cms: the message has no signers, nothing was verified")
	// ErrNoTrustAnchors is returned when verification was given no Roots and
	// SignatureOnly was not set. It is validate.ErrNoTrustAnchors and matches
	// onecrypto.ErrPolicy.
	ErrNoTrustAnchors = validate.ErrNoTrustAnchors
)

func malformed(what string) error { return errs.New(errs.ErrFormat, "cms: malformed "+what) }

func unsupported(what string) error {
	return errs.New(errs.ErrUnsupported, "cms: "+what+" not supported")
}

func limited(what string) error { return errs.New(errs.ErrLimit, "cms: "+what+" limit exceeded") }

func derOptions(l policy.Limits) der.Options {
	return der.Options{MaxDepth: l.MaxDepth, MaxElements: l.MaxElements}
}

// ContentInfo is the outer wrapper of every message (RFC 5652 3).
type ContentInfo struct {
	ContentType asn1.ObjectIdentifier
	// Content is the complete encoding of the element inside the explicit tag.
	Content []byte
	Raw     []byte
}

// ParseContentInfo reads the outer wrapper of a whole message, which says what
// kind of message it is. The result aliases data.
func ParseContentInfo(data []byte, limits policy.Limits) (*ContentInfo, error) {
	ci, _, err := parseContentInfo(data, limits.WithDefaults())
	return ci, err
}

// members lists the members of e, a structure that has at most max of them.
// More make it malformed.
func members(e der.Element, max int, what string) ([]der.Element, error) {
	f, err := e.ChildrenMax(max)
	if tooMany(err) {
		err = malformed(what)
	}
	return f, err
}

// counted lists the members of e, of which a limit allows max. It stops there,
// so that a long list costs nothing.
func counted(e der.Element, max int, what string) ([]der.Element, error) {
	f, err := e.ChildrenMax(max)
	if tooMany(err) {
		err = limited(what + " count")
	}
	return f, err
}

func tooMany(err error) bool {
	var l *der.LimitError
	return errors.As(err, &l) && l.Limit == "child count"
}

func parseContentInfo(data []byte, l policy.Limits) (*ContentInfo, der.Element, error) {
	var none der.Element
	bad := malformed("ContentInfo")
	e, err := derOptions(l).Decode(data)
	if err != nil {
		return nil, none, err
	}
	f, err := members(e, 2, "ContentInfo")
	if err != nil {
		return nil, none, err
	}
	if !e.IsUniversal(der.TagSequence) || len(f) != 2 || !f[0].IsUniversal(der.TagOID) || !f[1].IsContext(0) {
		return nil, none, bad
	}
	t, err := f[0].OID()
	if err != nil {
		return nil, none, err
	}
	inner, err := f[1].Explicit()
	if err != nil {
		return nil, none, err
	}
	return &ContentInfo{ContentType: t, Content: inner.Raw, Raw: e.Raw}, inner, nil
}

func parseAttributes(e der.Element, max int) ([]Attribute, error) {
	items, err := counted(e, max, "attribute")
	if err != nil {
		return nil, err
	}
	bad := malformed("attribute")
	out := make([]Attribute, 0, len(items))
	for _, it := range items {
		f, err := members(it, 2, "attribute")
		if err != nil {
			return nil, err
		}
		if !it.IsUniversal(der.TagSequence) || len(f) != 2 || !f[0].IsUniversal(der.TagOID) || !f[1].IsUniversal(der.TagSet) {
			return nil, bad
		}
		t, err := f[0].OID()
		if err != nil {
			return nil, err
		}
		values, err := counted(f[1], max, "attribute value")
		if err != nil {
			return nil, err
		}
		a := Attribute{Type: t}
		for _, v := range values {
			a.Values = append(a.Values, v.Raw)
		}
		out = append(out, a)
	}
	return out, nil
}
