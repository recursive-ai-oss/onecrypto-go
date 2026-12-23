package ades

// Making CAdES baseline signatures (EN 319 122-1 sections 5 and 6).

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

// CAdESOptions shapes a new CMS signature. The zero value, or nil, makes an
// attached B-B signature. Further signed and unsigned attributes, the digest
// and RSASSA-PSS are chosen on the [cms.Signer].
type CAdESOptions struct {
	// Level to reach. LevelNone means LevelB. A level that cannot be reached
	// is an error, never a lower level.
	Level Level
	// Detached leaves the content out of the message.
	Detached bool
	// ContentType of the content. Empty means id-data.
	ContentType asn1.ObjectIdentifier
	// MimeType, when set, is signed as the mime-type attribute, and
	// ContentDescription in a content-hints attribute.
	MimeType           string
	ContentDescription string
	// SigningTime is the claimed time of signing. Zero means now.
	SigningTime time.Time
	// CommitmentTypes say what the signer commits to.
	CommitmentTypes []asn1.ObjectIdentifier
	// SignaturePolicy, when set, is written as an explicit policy identifier.
	// Its ID is an object identifier in dotted form.
	SignaturePolicy *SignaturePolicy
	// Certificates are carried besides the signer's and its chain.
	Certificates []*x509.Certificate
	// PKIXCertificates is Certificates in the form that also holds keys
	// crypto/x509 cannot; set one of the two.
	PKIXCertificates []*pkix.Certificate
	// Policy judges the algorithms and the key. Nil means policy.Standard.
	Policy *policy.Policy

	// Timestamper is needed for levels above LevelB.
	Timestamper Timestamper
	// TimestampHash is the hash of the time-stamp requests. Zero means
	// SHA-256.
	TimestampHash crypto.Hash
	// Validation holds the trust anchors and the revocation data, needed for
	// LevelLT and above.
	Validation *VerifyOptions
	// ValidationAttributes puts the validation data in the certificate-values
	// and revocation-values attributes instead of the certificates and crls
	// fields of the SignedData.
	ValidationAttributes bool
}

// parseDotted reads an object identifier in dotted form.
func parseDotted(s string) (asn1.ObjectIdentifier, error) {
	var oid asn1.ObjectIdentifier
	for _, part := range strings.Split(s, ".") {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 || part != strconv.Itoa(n) {
			return nil, formatError("an object identifier in dotted form was expected")
		}
		oid = append(oid, n)
	}
	if len(oid) < 2 || oid[0] > 2 || oid[0] < 2 && oid[1] > 39 {
		return nil, formatError("an object identifier in dotted form was expected")
	}
	return oid, nil
}

func hashOID(h crypto.Hash) (asn1.ObjectIdentifier, error) {
	for _, name := range []string{"sha256", "sha384", "sha512", "sha3-256", "sha3-384", "sha3-512"} {
		if d, ok := der.DigestByName(name); ok && d.Hash == h && h.Available() {
			return d.OID, nil
		}
	}
	return nil, unsupported("hash function")
}

// signedAttributes returns the attributes of the options.
func (o *CAdESOptions) signedAttributes() ([]cms.Attribute, error) {
	var out []cms.Attribute
	add := func(t asn1.ObjectIdentifier, build func(*der.Builder)) error {
		var b der.Builder
		build(&b)
		value, err := b.Bytes()
		if err != nil {
			return errs.Wrap(errs.ErrFormat, "ades: an attribute cannot be encoded", err)
		}
		out = append(out, cms.Attribute{Type: t, Values: [][]byte{value}})
		return nil
	}
	contentType := o.ContentType
	if len(contentType) == 0 {
		contentType = cms.OIDData
	}
	if o.MimeType != "" {
		if err := add(oidMimeType, func(b *der.Builder) { b.UTF8String(o.MimeType) }); err != nil {
			return nil, err
		}
	}
	if o.ContentDescription != "" {
		err := add(oidContentHints, func(b *der.Builder) {
			b.Sequence(func(b *der.Builder) {
				b.UTF8String(o.ContentDescription)
				b.OID(contentType)
			})
		})
		if err != nil {
			return nil, err
		}
	}
	if len(o.CommitmentTypes) > 0 {
		var a cms.Attribute
		a.Type = oidCommitmentType
		for _, id := range o.CommitmentTypes {
			var b der.Builder
			b.Sequence(func(b *der.Builder) { b.OID(id) })
			value, err := b.Bytes()
			if err != nil {
				return nil, errs.Wrap(errs.ErrFormat, "ades: commitment type", err)
			}
			a.Values = append(a.Values, value)
		}
		out = append(out, a)
	}
	if p := o.SignaturePolicy; p != nil {
		id, err := parseDotted(p.ID)
		if err != nil {
			return nil, err
		}
		hash, err := hashOID(p.Hash)
		if err != nil || len(p.Digest) != p.Hash.Size() {
			return nil, formatError("a signature policy needs an identifier and a digest")
		}
		for _, r := range p.URI {
			if r < 0x20 || r > 0x7e {
				return nil, formatError("the URI of a signature policy is not ASCII")
			}
		}
		err = add(oidSignaturePolicy, func(b *der.Builder) {
			b.Sequence(func(b *der.Builder) {
				b.OID(id)
				b.Sequence(func(b *der.Builder) {
					b.Sequence(func(b *der.Builder) { b.OID(hash) })
					b.OctetString(p.Digest)
				})
				if p.URI != "" {
					b.Sequence(func(b *der.Builder) {
						b.Sequence(func(b *der.Builder) {
							b.OID(oidPolicyURI)
							b.IA5String(p.URI)
						})
					})
				}
			})
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// prepareSigner returns the signer with the attributes of the options, and the
// options of package cms.
func (o *CAdESOptions) prepareSigner(signer cms.Signer) ([]cms.Signer, *cms.SignOptions, error) {
	attributes, err := o.signedAttributes()
	if err != nil {
		return nil, nil, err
	}
	// EN 319 122-1 section 6.3: the baseline signature has both.
	if signer.NoSignedAttributes {
		return nil, nil, unsupported("a signature without signed attributes is not CAdES")
	}
	signer.SignedAttributes = slices.Concat(signer.SignedAttributes, attributes)
	return []cms.Signer{signer}, &cms.SignOptions{
		Detached: o.Detached, ContentType: o.ContentType, Certificates: o.Certificates, PKIXCertificates: o.PKIXCertificates,
		SigningTime: o.SigningTime, Policy: o.Policy,
	}, nil
}

// check refuses a level that cannot be reached with what the options hold,
// before anything is signed.
func (o *CAdESOptions) check() error {
	switch {
	case o.Level > LevelLTA:
		return unsupported("unknown level")
	case o.Level > LevelB && o.Timestamper == nil:
		return ErrValidationData
	case o.Level > LevelT && (o.Validation == nil || !o.Validation.hasRoots() && o.Validation.TrustedLists == nil):
		return ErrValidationData
	}
	return nil
}

func (o *CAdESOptions) augmentation(content []byte) *AugmentOptions {
	a := &AugmentOptions{Timestamper: o.Timestamper, TimestampHash: o.TimestampHash, ValidationAttributes: o.ValidationAttributes}
	if o.Validation != nil {
		a.Validation = *o.Validation
	}
	if a.Validation.Policy == nil {
		a.Validation.Policy = o.Policy
	}
	if o.Detached {
		a.Content = content
	}
	return a
}

// SignCAdES signs content and returns the CMS SignedData in DER. signer needs
// a Key and a certificate.
//
// Levels above B-B need opts.Timestamper, and B-LT and B-LTA also
// opts.Validation. ctx is passed to the Timestamper.
func SignCAdES(ctx context.Context, content []byte, signer cms.Signer, opts *CAdESOptions) ([]byte, error) {
	var o CAdESOptions
	if opts != nil {
		o = *opts
	}
	if err := o.check(); err != nil {
		return nil, err
	}
	signers, so, err := o.prepareSigner(signer)
	if err != nil {
		return nil, err
	}
	message, err := cms.SignBytes(content, signers, so)
	if err != nil || o.Level <= LevelB {
		return message, err
	}
	return AugmentCAdES(ctx, message, o.Level, o.augmentation(content))
}

// PrepareCAdES builds a B-B signature up to its value, for signing in two
// phases: sign what [cms.Prepared.ToBeSigned] says and complete it. Higher
// levels are then reached with [AugmentCAdES], so opts.Level may not ask for
// one. signer.Key may be nil.
func PrepareCAdES(content io.Reader, signer cms.Signer, opts *CAdESOptions) (*cms.Prepared, error) {
	var o CAdESOptions
	if opts != nil {
		o = *opts
	}
	if o.Level > LevelB {
		return nil, unsupported("a two-phase signature starts at B-B: augment it afterwards")
	}
	signers, so, err := o.prepareSigner(signer)
	if err != nil {
		return nil, err
	}
	return cms.Prepare(content, signers, so)
}
