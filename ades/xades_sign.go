package ades

import (
	"context"
	"crypto"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/stdpolicy"
	"recursiveai.org/go/onecrypto/internal/xmltree"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/xmldsig"
)

// Form is where the signed data sits relative to the signature.
type Form uint8

// The forms. They apply when XAdESOptions.References is empty.
const (
	// Enveloped puts the signature in the XML document it signs.
	Enveloped Form = iota
	// Enveloping holds the signed octets, in base64, in the signature.
	Enveloping
	// EnvelopingXML holds the signed XML in the signature.
	EnvelopingXML
	// Detached signs content that stays outside, named by XAdESOptions.URI.
	Detached
)

// SignaturePolicy names the signature policy a signer follows (EN 319 132-1
// section 5.2.9, EN 319 122-1 section 5.2.9). Its content is not evaluated by this package.
type SignaturePolicy struct {
	// ID identifies the policy: a URI in XML, an object identifier in dotted
	// form in CMS.
	ID string
	// Hash and Digest are of the policy document.
	Hash   crypto.Hash
	Digest []byte
	// URI, when set, says where the policy document is found. Nothing is
	// fetched from it.
	URI string
}

// XAdESOptions shapes a new signature. The zero value, or nil, makes an
// enveloped B-B signature of the whole document.
type XAdESOptions struct {
	// Level to reach. LevelNone means LevelB. A level that cannot be reached
	// is an error, never a lower level.
	Level Level
	Form  Form
	// URI names the content of a Detached signature.
	URI string
	// MimeType of the signed data. Empty means text/xml for XML and
	// application/octet-stream otherwise.
	MimeType string

	// References, when not empty, are what is signed, as in
	// [xmldsig.SignOptions]: transforms of a package format such as OOXML or
	// ODF plug in here and in Transforms. The data argument of the signing
	// call is then the XML document the signature goes into, or nil for a
	// signature on its own. The reference of the signed properties is added.
	References []xmldsig.SignReference
	// Objects are further ds:Object elements.
	Objects []xmldsig.Object
	// MimeTypes gives the MimeType of References by their URI.
	MimeTypes map[string]string
	// ID is the Id of the Signature element. Empty means a random one.
	ID string
	// ParentID names the element of the document that receives the signature
	// as its last child. Empty means the document element.
	ParentID string
	// CanonicalizationMethod of SignedInfo, of the signed properties and of
	// the time-stamps. Empty means exclusive canonicalization.
	CanonicalizationMethod string

	// SigningTime is the claimed time of signing. Zero means now.
	SigningTime time.Time
	// CommitmentTypes are URIs saying what the signer commits to.
	CommitmentTypes []string
	ClaimedRoles    []string
	// SignaturePolicy, when set, is written as an explicit policy identifier.
	SignaturePolicy *SignaturePolicy
	// SignaturePolicyImplied writes that a policy follows from the signed
	// data or its context, without naming one (EN 319 132-1 section 5.2.9);
	// Office signatures carry this ([MS-OFFCRYPTO] 2.5.2.6). Setting it
	// together with SignaturePolicy is an error.
	SignaturePolicyImplied bool

	Resolver   xmldsig.Resolver
	Transforms map[string]xmldsig.TransformFunc
	// Policy judges the algorithms and the key. Nil means policy.Standard.
	Policy *policy.Policy

	// Timestamper is needed for levels above LevelB.
	Timestamper Timestamper
	// Validation holds the trust anchors and the revocation data, needed for
	// LevelLT and above. Its Resolver, Transforms and Policy default to those
	// above.
	Validation *VerifyOptions
}

func randomID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", errs.Wrap(errs.ErrUnsupported, "ades: no randomness", err)
	}
	return "xades-" + hex.EncodeToString(b[:]), nil
}

// xmlWriter builds fragments of XML.
type xmlWriter struct{ b []byte }

// open writes a start tag. attrs alternates names and values; an empty value
// is left out.
func (w *xmlWriter) open(name string, attrs ...string) {
	w.b = append(w.b, "<"+name...)
	for i := 0; i < len(attrs); i += 2 {
		if attrs[i+1] != "" {
			w.b = append(w.b, " "+attrs[i]+`="`...)
			w.b = xmltree.EscapeAttr(w.b, attrs[i+1])
			w.b = append(w.b, '"')
		}
	}
	w.b = append(w.b, '>')
}

func (w *xmlWriter) close(name string) { w.b = append(w.b, "</"+name+">"...) }

func (w *xmlWriter) leaf(name, value string, attrs ...string) {
	w.open(name, attrs...)
	w.b = xmltree.EscapeText(w.b, value)
	w.close(name)
}

func (w *xmlWriter) binary(name string, value []byte, attrs ...string) {
	w.open(name, attrs...)
	w.b = base64.StdEncoding.AppendEncode(w.b, value)
	w.close(name)
}

func (w *xmlWriter) digest(h crypto.Hash, value []byte) {
	w.open("ds:DigestMethod", "Algorithm", digestURI(h))
	w.close("ds:DigestMethod")
	w.binary("ds:DigestValue", value)
}

type signingPlan struct {
	options XAdESOptions
	signer  xmldsig.Signer
}

// PrepareXAdES builds a B-B signature up to its value, for signing in two
// phases: sign what [xmldsig.Prepared] says and call its Complete. The state
// serialises. Higher levels are then reached with [AugmentXAdES], so
// opts.Level may not ask for one. signer.Key may be nil; the certificate is
// required.
func PrepareXAdES(data []byte, signer xmldsig.Signer, opts *XAdESOptions) (*xmldsig.Prepared, error) {
	var o XAdESOptions
	if opts != nil {
		o = *opts
	}
	if o.Level > LevelB {
		return nil, unsupported("a two-phase signature starts at B-B: augment it afterwards")
	}
	return prepare(data, signingPlan{o, signer})
}

// SignXAdES signs and returns the signed document. What data is depends on
// opts.Form: the document to sign (Enveloped), the content (Enveloping,
// Detached) or the XML to hold (EnvelopingXML); see also
// XAdESOptions.References.
//
// signer needs a Key and a certificate. An enveloped signature leaves out all
// signatures from what it signs, so that several can sign one document; a
// signature that would break one already there is refused.
//
// Levels above B-B need opts.Timestamper, and B-LT and B-LTA also
// opts.Validation. ctx is passed to the Timestamper.
func SignXAdES(ctx context.Context, data []byte, signer xmldsig.Signer, opts *XAdESOptions) ([]byte, error) {
	var o XAdESOptions
	if opts != nil {
		o = *opts
	}
	if signer.Key == nil {
		return nil, errs.New(errs.ErrWrongKey, "ades: signer without a key")
	}
	if o.Level > LevelLTA {
		return nil, unsupported("unknown level")
	}
	if o.Level > LevelB && o.Timestamper == nil {
		return nil, ErrValidationData
	}
	if o.Level > LevelT && (o.Validation == nil || !o.Validation.hasRoots()) {
		return nil, ErrValidationData
	}
	if o.ID == "" {
		var err error
		if o.ID, err = randomID(); err != nil {
			return nil, err
		}
	}
	prepared, err := prepare(data, signingPlan{o, signer})
	if err != nil {
		return nil, err
	}
	signed, err := prepared.Sign(signer.Key)
	if err != nil {
		return nil, err
	}
	if o.Level <= LevelB {
		return signed.Bytes(), nil
	}
	a := AugmentOptions{Timestamper: o.Timestamper, SignatureID: o.ID, CanonicalizationMethod: o.CanonicalizationMethod}
	if o.Validation != nil {
		a.Validation = *o.Validation
	}
	v := &a.Validation
	if v.Resolver == nil {
		v.Resolver = o.resolver(data)
	}
	if v.Transforms == nil {
		v.Transforms = o.Transforms
	}
	if v.Policy == nil {
		v.Policy = o.Policy
	}
	return AugmentXAdES(ctx, signed.Bytes(), o.Level, &a)
}

// resolver returns the caller's Resolver, or one for the content of a detached
// signature.
func (o *XAdESOptions) resolver(data []byte) xmldsig.Resolver {
	if o.Resolver != nil || len(o.References) > 0 || o.Form != Detached {
		return o.Resolver
	}
	uri := o.URI
	return func(u string) (xmldsig.External, error) {
		if u != uri {
			return xmldsig.External{}, unsupported("no content for this URI")
		}
		if data == nil {
			return xmldsig.External{Data: []byte{}}, nil
		}
		return xmldsig.External{Data: data}, nil
	}
}

// stripDeclaration removes what may only begin a document.
func stripDeclaration(data []byte) ([]byte, error) {
	d, err := xmldsig.Parse(data, xmldsig.Limits{})
	if err != nil {
		return nil, err
	}
	s := string(d.Bytes())
	s = strings.TrimPrefix(s, "\ufeff")
	if strings.HasPrefix(s, "<?xml") && len(s) > 5 && strings.ContainsRune(" \t\r\n", rune(s[5])) {
		if i := strings.Index(s, "?>"); i >= 0 {
			s = s[i+2:]
		}
	}
	return []byte(s), nil
}

func prepare(data []byte, plan signingPlan) (*xmldsig.Prepared, error) {
	o, signer := plan.options, plan.signer
	var certificateDER []byte
	switch {
	case signer.Certificate != nil:
		certificateDER = signer.Certificate.Raw
	case signer.PKIXCertificate != nil:
		certificateDER = signer.PKIXCertificate.Raw
	}
	leaf := readCertificate(certificateDER)
	if leaf == nil || leaf.key == nil {
		return nil, errs.New(errs.ErrWrongKey, "ades: the signer needs a certificate")
	}
	if o.SignaturePolicyImplied && o.SignaturePolicy != nil {
		return nil, formatError("SignaturePolicy and SignaturePolicyImplied are both set: a signature has one or the other")
	}
	if o.Policy == nil {
		o.Policy = stdpolicy.Get()
	}
	if o.CanonicalizationMethod == "" {
		o.CanonicalizationMethod = xmldsig.ExclusiveC14N
	}
	if o.ID == "" {
		var err error
		if o.ID, err = randomID(); err != nil {
			return nil, err
		}
	}
	hash := signer.Hash
	if hash == 0 {
		h, err := cms.DefaultDigest(leaf.key)
		if err != nil {
			return nil, err
		}
		if hash = h; hash == 0 {
			hash = crypto.SHA512
		}
	}
	if digestURI(hash) == "" || !hash.Available() {
		return nil, unsupported("digest algorithm not supported")
	}
	if err := o.Policy.Check(policy.HashAlgorithm(hash), policy.UseSign, time.Time{}).Err(); err != nil {
		return nil, err
	}

	refs := slices.Clone(o.References)
	objects := slices.Clone(o.Objects)
	mimes := map[string]string{}
	host := data
	c14n := xmldsig.Transform{Algorithm: o.CanonicalizationMethod}
	mime := func(fallback string) string {
		if o.MimeType != "" {
			return o.MimeType
		}
		return fallback
	}
	if len(refs) == 0 {
		object := o.ID + "-object"
		switch o.Form {
		case Enveloped:
			if data == nil {
				return nil, formatError("there is no document to sign")
			}
			refs = []xmldsig.SignReference{{URI: "", Transforms: []xmldsig.Transform{{Algorithm: xmldsig.XPathFilter2}, c14n}}}
			mimes[""] = mime("text/xml")
		case Enveloping:
			host = nil
			m := mime("application/octet-stream")
			objects = append(objects, xmldsig.Object{ID: object, MimeType: m, Encoding: xmldsig.Base64,
				Content: []byte(base64.StdEncoding.EncodeToString(data))})
			refs = []xmldsig.SignReference{{URI: "#" + object, Type: xmldsig.Namespace + "Object",
				Transforms: []xmldsig.Transform{{Algorithm: xmldsig.Base64}}}}
			mimes["#"+object] = m
		case EnvelopingXML:
			host = nil
			content, err := stripDeclaration(data)
			if err != nil {
				return nil, err
			}
			objects = append(objects, xmldsig.Object{ID: object, Content: content})
			refs = []xmldsig.SignReference{{URI: "#" + object, Type: xmldsig.Namespace + "Object", Transforms: []xmldsig.Transform{c14n}}}
			mimes["#"+object] = mime("text/xml")
		case Detached:
			host = nil
			if o.URI == "" || o.URI[0] == '#' {
				return nil, formatError("a detached signature needs the URI of its content")
			}
			refs = []xmldsig.SignReference{{URI: o.URI}}
			mimes[o.URI] = mime("application/octet-stream")
		default:
			return nil, unsupported("unknown form")
		}
	}
	resolver := o.resolver(data)

	propertiesID := o.ID + "-signedprops"
	w := &xmlWriter{}
	w.open("xades:QualifyingProperties", "xmlns:xades", nsXAdES, "Target", "#"+o.ID)
	w.open("xades:SignedProperties", "Id", propertiesID)
	w.open("xades:SignedSignatureProperties")
	at := o.SigningTime
	if at.IsZero() {
		at = time.Now()
	}
	w.leaf("xades:SigningTime", at.UTC().Format("2006-01-02T15:04:05Z"))
	h := hash.New()
	h.Write(leaf.raw)
	var issuer der.Builder
	// IssuerSerial (RFC 5035 section 4): the issuer as a directoryName.
	issuer.Sequence(func(b *der.Builder) {
		b.Sequence(func(b *der.Builder) {
			b.Explicit(4, func(b *der.Builder) { b.Raw(leaf.full.Issuer.Raw) })
		})
		b.BigInt(leaf.full.SerialNumber)
	})
	issuerSerial, err := issuer.Bytes()
	if err != nil {
		return nil, err
	}
	w.open("xades:SigningCertificateV2")
	w.open("xades:Cert")
	w.open("xades:CertDigest")
	w.digest(hash, h.Sum(nil))
	w.close("xades:CertDigest")
	w.binary("xades:IssuerSerialV2", issuerSerial)
	w.close("xades:Cert")
	w.close("xades:SigningCertificateV2")
	if p := o.SignaturePolicy; p != nil {
		if p.ID == "" || digestURI(p.Hash) == "" || len(p.Digest) == 0 {
			return nil, formatError("a signature policy needs an identifier and a digest")
		}
		w.open("xades:SignaturePolicyIdentifier")
		w.open("xades:SignaturePolicyId")
		w.open("xades:SigPolicyId")
		w.leaf("xades:Identifier", p.ID)
		w.close("xades:SigPolicyId")
		w.open("xades:SigPolicyHash")
		w.digest(p.Hash, p.Digest)
		w.close("xades:SigPolicyHash")
		if p.URI != "" {
			w.open("xades:SigPolicyQualifiers")
			w.open("xades:SigPolicyQualifier")
			w.leaf("xades:SPURI", p.URI)
			w.close("xades:SigPolicyQualifier")
			w.close("xades:SigPolicyQualifiers")
		}
		w.close("xades:SignaturePolicyId")
		w.close("xades:SignaturePolicyIdentifier")
	}
	if o.SignaturePolicyImplied {
		w.open("xades:SignaturePolicyIdentifier")
		w.open("xades:SignaturePolicyImplied")
		w.close("xades:SignaturePolicyImplied")
		w.close("xades:SignaturePolicyIdentifier")
	}
	if len(o.ClaimedRoles) > 0 {
		w.open("xades:SignerRoleV2")
		w.open("xades:ClaimedRoles")
		for _, r := range o.ClaimedRoles {
			w.leaf("xades:ClaimedRole", r)
		}
		w.close("xades:ClaimedRoles")
		w.close("xades:SignerRoleV2")
	}
	w.close("xades:SignedSignatureProperties")

	// EN 319 132-1 section 5.2.4: each signed data object has its format.
	w.open("xades:SignedDataObjectProperties")
	for i := range refs {
		r := &refs[i]
		if r.ID == "" {
			r.ID = o.ID + "-ref" + strconv.Itoa(i)
		}
		m := o.MimeTypes[r.URI]
		if m == "" {
			m = mimes[r.URI]
		}
		if m == "" {
			if r.URI == "" || r.URI[0] == '#' {
				m = "text/xml"
			} else {
				m = "application/octet-stream"
			}
		}
		w.open("xades:DataObjectFormat", "ObjectReference", "#"+r.ID)
		w.leaf("xades:MimeType", m)
		w.close("xades:DataObjectFormat")
	}
	for _, c := range o.CommitmentTypes {
		w.open("xades:CommitmentTypeIndication")
		w.open("xades:CommitmentTypeId")
		w.leaf("xades:Identifier", c)
		w.close("xades:CommitmentTypeId")
		w.open("xades:AllSignedDataObjects")
		w.close("xades:AllSignedDataObjects")
		w.close("xades:CommitmentTypeIndication")
	}
	w.close("xades:SignedDataObjectProperties")
	w.close("xades:SignedProperties")
	w.close("xades:QualifyingProperties")

	refs = append(refs, xmldsig.SignReference{URI: "#" + propertiesID, Type: TypeSignedProperties, Transforms: []xmldsig.Transform{c14n}})
	objects = append(objects, xmldsig.Object{Content: w.b})

	signing := &xmldsig.SignOptions{
		ID: o.ID, CanonicalizationMethod: o.CanonicalizationMethod, References: refs, Objects: objects,
		Resolver: resolver, Transforms: o.Transforms, Policy: o.Policy,
	}
	var d *xmldsig.Document
	if host != nil {
		var err error
		if d, err = xmldsig.Parse(host, xmldsig.Limits{}); err != nil {
			return nil, err
		}
		parent := d.Root()
		if o.ParentID != "" {
			var ok bool
			if parent, ok = d.ElementByID(o.ParentID); !ok {
				return nil, formatError("no element has the ParentID")
			}
		}
		signing.Parent = parent
		if err := keepsSignatures(d, parent, &o, resolver); err != nil {
			return nil, err
		}
	}
	signer.Hash = hash
	return xmldsig.Prepare(d, signer, signing)
}

// keepsSignatures refuses a document in which adding a signature under parent
// would break one that holds now.
func keepsSignatures(d *xmldsig.Document, parent xmldsig.Element, o *XAdESOptions, resolver xmldsig.Resolver) error {
	if len(d.Signatures()) == 0 {
		return nil
	}
	probe, err := d.Insert(parent, []byte(`<ds:Signature xmlns:ds="`+xmldsig.Namespace+`"></ds:Signature>`))
	if err != nil {
		return err
	}
	after := slices.DeleteFunc(probe.Signatures(), func(e xmldsig.Element) bool { return len(e.Children()) == 0 })
	before := d.Signatures()
	if len(before) > 64 {
		return limited("signature count")
	}
	check := &xmldsig.VerifyOptions{SignatureOnly: true, AllowBrokenManifests: true, Resolver: resolver, Transforms: o.Transforms, Policy: o.Policy}
	for i, s := range before {
		if _, err := d.VerifySignature(s, check); err != nil {
			continue
		}
		if i >= len(after) {
			return unsupported("adding a signature would break one that is there")
		}
		if _, err := probe.VerifySignature(after[i], check); err != nil {
			return unsupported("adding a signature would break one that is there")
		}
	}
	return nil
}
