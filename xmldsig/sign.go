package xmldsig

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"math/big"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/ed448"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/msgsign"
	"recursiveai.org/go/onecrypto/internal/stdpolicy"
	"recursiveai.org/go/onecrypto/internal/xmltree"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

// Signer is who signs. Every signature is checked against the public key
// before it is put in a document.
type Signer struct {
	// Key signs: RSA, ECDSA on a NIST or Brainpool curve, Ed25519 or Ed448.
	// It may be a key held
	// in memory, a hardware token or a remote service. It may be nil only for
	// [Prepare].
	Key crypto.Signer
	// Certificate goes into KeyInfo. It may be nil, and then there is no
	// KeyInfo.
	Certificate *x509.Certificate
	// PKIXCertificate is for a certificate that crypto/x509 cannot read, as
	// with Brainpool keys: it goes into KeyInfo when Certificate is nil.
	PKIXCertificate *pkix.Certificate
	// Chain holds further certificates for KeyInfo.
	Chain []*x509.Certificate
	// PKIXChain is Chain in the form that also holds keys crypto/x509 cannot;
	// set one of the two.
	PKIXChain []*pkix.Certificate
	// Hash is the hash of the signature and of the references that name none.
	// Zero means [cms.DefaultDigest] of the key.
	Hash crypto.Hash
	// PSS selects RSASSA-PSS instead of PKCS #1 v1.5 for an RSA key.
	PSS bool
}

// String does not show the key, so that printing or logging does not leak it.
func (Signer) String() string { return "xmldsig.Signer" }

// GoString does the same for %#v.
func (v Signer) GoString() string { return v.String() }

// Transform is a transform to apply to a reference.
type Transform struct {
	// Algorithm is EnvelopedSignature, XPathFilter2, Base64, a
	// canonicalization method, or one of SignOptions.Transforms.
	Algorithm string
	// InclusivePrefixes is the InclusiveNamespaces PrefixList of exclusive
	// canonicalization.
	InclusivePrefixes []string
	// Params is XML content for the Transform element, for transforms of
	// SignOptions.Transforms. XPathFilter2 needs none.
	Params []byte
}

// SignReference is something to sign.
type SignReference struct {
	ID string
	// URI is "" for the whole document, "#id" for an element (of the document
	// or of the new signature), "#xpointer(/)" or "#xpointer(id('id'))" to
	// keep comments, and otherwise a name for SignOptions.Resolver.
	URI  string
	Type string
	// Transforms are applied in order. A same-document reference without a
	// canonicalization is digested in Canonical XML 1.0 form.
	Transforms []Transform
	// Hash is the digest of this reference. Zero means the signer's hash.
	Hash crypto.Hash
}

// Object is a ds:Object of a new signature.
type Object struct {
	ID, MimeType, Encoding string
	// Manifest, when not empty, is written as a Manifest with ManifestID ahead
	// of Content, and its digests are computed.
	Manifest   []SignReference
	ManifestID string
	// Content is XML content. It is read in the context of the Object, which
	// has the signature's namespace declaration in scope.
	Content []byte
}

// SignOptions shapes a new signature. The zero value, or nil, signs the whole
// document with an enveloped signature.
type SignOptions struct {
	// ID is the Id of the Signature element.
	ID string
	// CanonicalizationMethod of SignedInfo. Empty means ExclusiveC14N.
	CanonicalizationMethod string
	InclusivePrefixes      []string
	// References to sign. Empty means the whole document, with the
	// enveloped-signature transform and exclusive canonicalization.
	References []SignReference
	Objects    []Object
	// Parent receives the Signature as its last child. The zero Element means
	// the document element.
	Parent Element
	// NoPrefix writes the signature with a default namespace declaration
	// instead of the ds prefix. Content of Objects and Params then inherits it.
	NoPrefix bool

	Resolver   Resolver
	Transforms map[string]TransformFunc
	// Policy judges the algorithms and the key. Nil means policy.Standard.
	Policy *policy.Policy
}

// Prepared is a signature waiting for its value, for signing in two phases.
type Prepared struct {
	doc        *Document
	start      int
	signedInfo []byte
	scheme     scheme
	public     crypto.PublicKey
	value      *xmltree.Node
}

// Sign adds a signature to a document and returns the result. With a nil data
// the result is a document whose root is the Signature, and References must
// say what it signs.
//
// The default signs the whole document with an enveloped signature. It refuses
// a document that is signed already, as a second such signature would break
// the first: sign with the XPathFilter2 transform, or name what to sign.
func Sign(data []byte, signer Signer, opts *SignOptions) ([]byte, error) {
	var d *Document
	if data != nil {
		var err error
		if d, err = Parse(data, Limits{}); err != nil {
			return nil, err
		}
	}
	p, err := prepareToSign(d, signer, opts)
	if err != nil {
		return nil, err
	}
	value, err := p.signature(signer.Key)
	if err != nil {
		return nil, err
	}
	text, err := p.valueText(value)
	if err != nil {
		return nil, err
	}
	// Only the octets are wanted: no need to read the result again.
	if out, ok := p.doc.tree.Filled([]*xmltree.Node{p.value}, []string{text}, p.doc.limits.tree()); ok {
		return out, nil
	}
	out, err := p.complete(text)
	if err != nil {
		return nil, err
	}
	return out.tree.Source, nil
}

// SignDocument is [Sign] for a parsed document, or nil.
func SignDocument(d *Document, signer Signer, opts *SignOptions) (*Document, error) {
	p, err := prepareToSign(d, signer, opts)
	if err != nil {
		return nil, err
	}
	return p.Sign(signer.Key)
}

func prepareToSign(d *Document, signer Signer, opts *SignOptions) (*Prepared, error) {
	if signer.Key == nil {
		return nil, errs.New(errs.ErrWrongKey, "xmldsig: signer without a key")
	}
	return Prepare(d, signer, opts)
}

// Sign signs the prepared state with the key of the certificate it was
// prepared for and completes the document.
func (p *Prepared) Sign(key crypto.Signer) (*Document, error) {
	value, err := p.signature(key)
	if err != nil {
		return nil, err
	}
	return p.Complete(value)
}

// signature has the key sign the prepared state.
func (p *Prepared) signature(key crypto.Signer) ([]byte, error) {
	if key == nil {
		return nil, errs.New(errs.ErrWrongKey, "xmldsig: signer without a key")
	}
	message, options := p.signedInfo, crypto.SignerOpts(crypto.Hash(0))
	if !p.scheme.eddsa() {
		h := p.scheme.hash.New()
		h.Write(message)
		message, options = h.Sum(nil), p.scheme.hash
		if p.scheme.kind == kindPSS {
			options = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: p.scheme.hash}
		}
	}
	return msgsign.Sign(key, rand.Reader, p.signedInfo, message, options)
}

func (s Signer) public() (crypto.PublicKey, error) {
	var key crypto.PublicKey
	if s.Key != nil {
		key = s.Key.Public()
	}
	der := s.certificate()
	if der == nil {
		if key == nil {
			return nil, errs.New(errs.ErrWrongKey, "xmldsig: signer without a key or a certificate")
		}
		return key, nil
	}
	c := readCertificate(der)
	if c == nil {
		return nil, unsupported("the key of the certificate is not supported")
	}
	if key != nil {
		k, ok := key.(interface{ Equal(crypto.PublicKey) bool })
		if !ok || !k.Equal(c.key) {
			return nil, errs.New(errs.ErrWrongKey, "xmldsig: the key is not the one of the certificate")
		}
	}
	return c.key, nil
}

// certificate returns the encoding of the signer certificate, or nil.
func (s Signer) certificate() []byte {
	switch {
	case s.Certificate != nil:
		return s.Certificate.Raw
	case s.PKIXCertificate != nil:
		return s.PKIXCertificate.Raw
	}
	return nil
}

func (s Signer) scheme(pub crypto.PublicKey) (scheme, string, error) {
	out := scheme{hash: s.Hash}
	switch k := pub.(type) {
	case *rsa.PublicKey:
		out.kind = kindRSA
		if s.PSS {
			out.kind = kindPSS
		}
	case *ecdsa.PublicKey:
		if k.Curve == elliptic.P224() || k.Curve == elliptic.P256() || k.Curve == elliptic.P384() || k.Curve == elliptic.P521() {
			out.kind = kindECDSA
		}
	case *brainpool.PublicKey:
		if k != nil && k.Curve() != nil {
			out.kind = kindECDSA
		}
	case ed25519.PublicKey:
		out.kind, out.hash = kindEd25519, crypto.SHA512
	case ed448.PublicKey:
		out.kind, out.hash = kindEd448, 0
	}
	if out.kind == 0 {
		return out, "", unsupported("signing key type not supported")
	}
	if out.hash == 0 && out.kind != kindEd448 {
		var err error
		if out.hash, err = cms.DefaultDigest(pub); err != nil {
			return out, "", err
		}
	}
	if out.kind == kindPSS {
		out.salt = out.hash.Size()
	}
	for _, m := range signatureMethods {
		if m.kind == out.kind && m.hash == out.hash {
			return out, m.uri, nil
		}
	}
	return out, "", unsupported("no signature method for this key and hash")
}

// writer builds the XML of a new signature, with its values left empty.
type writer struct {
	b      []byte
	prefix string
}

// open writes a start tag. attrs alternates names and values; an empty value
// is left out.
func (w *writer) open(name string, attrs ...string) {
	w.b = append(w.b, '<')
	w.b = append(w.b, w.prefix+name...)
	for i := 0; i < len(attrs); i += 2 {
		if attrs[i+1] != "" {
			w.attr(attrs[i], attrs[i+1])
		}
	}
	w.b = append(w.b, '>')
}

func (w *writer) attr(name, value string) {
	w.b = append(w.b, ' ')
	w.b = append(w.b, name...)
	w.b = append(w.b, `="`...)
	w.b = xmltree.EscapeAttr(w.b, value)
	w.b = append(w.b, '"')
}

func (w *writer) close(name string) {
	w.b = append(w.b, "</"+w.prefix+name+">"...)
}

func (w *writer) inclusive(prefixes []string) {
	if len(prefixes) == 0 {
		return
	}
	w.b = append(w.b, "<ec:InclusiveNamespaces"...)
	w.attr("xmlns:ec", ExclusiveC14N)
	w.attr("PrefixList", strings.Join(prefixes, " "))
	w.b = append(w.b, "></ec:InclusiveNamespaces>"...)
}

const filterSubtract = `<f:XPath xmlns:f="` + XPathFilter2 + `" xmlns:ds="` + Namespace +
	`" Filter="subtract">/descendant::ds:Signature</f:XPath>`

func (w *writer) reference(r SignReference, h crypto.Hash, p *policy.Policy) error {
	if r.Hash != 0 {
		h = r.Hash
	}
	uri := digestURI(h)
	if uri == "" {
		return unsupported("digest algorithm not supported")
	}
	if err := p.Check(policy.HashAlgorithm(h), policy.UseSign, time.Time{}).Err(); err != nil {
		return err
	}
	w.b = append(w.b, "<"+w.prefix+"Reference"...)
	if r.ID != "" {
		w.attr("Id", r.ID)
	}
	// An empty URI means the whole document and is written.
	w.attr("URI", r.URI)
	if r.Type != "" {
		w.attr("Type", r.Type)
	}
	w.b = append(w.b, '>')
	if len(r.Transforms) > 0 {
		w.open("Transforms")
		for _, t := range r.Transforms {
			w.open("Transform", "Algorithm", t.Algorithm)
			if t.Algorithm == XPathFilter2 && t.Params == nil {
				w.b = append(w.b, filterSubtract...)
			}
			w.inclusive(t.InclusivePrefixes)
			w.close("Transform")
		}
		w.close("Transforms")
	}
	w.open("DigestMethod", "Algorithm", uri)
	w.close("DigestMethod")
	w.open("DigestValue")
	w.close("DigestValue")
	w.close("Reference")
	return nil
}

// Prepare builds a signature up to its value: the references are read and
// digested, and SignedInfo is ready to be signed by signer. d may be nil, as
// for [Sign].
func Prepare(d *Document, signer Signer, opts *SignOptions) (*Prepared, error) {
	var o SignOptions
	if opts != nil {
		o = *opts
	}
	if o.Policy == nil {
		o.Policy = stdpolicy.Get()
	}
	if o.CanonicalizationMethod == "" {
		o.CanonicalizationMethod = ExclusiveC14N
	}
	if _, err := method(o.CanonicalizationMethod, o.InclusivePrefixes); err != nil {
		return nil, err
	}
	pub, err := signer.public()
	if err != nil {
		return nil, err
	}
	s, uri, err := signer.scheme(pub)
	if err != nil {
		return nil, err
	}
	if err := o.Policy.CheckKey(pub, policy.UseSign, time.Time{}).Err(); err != nil {
		return nil, err
	}
	if !s.eddsa() {
		if err := o.Policy.Check(policy.HashAlgorithm(s.hash), policy.UseSign, time.Time{}).Err(); err != nil {
			return nil, err
		}
	}
	refs := o.References
	if len(refs) == 0 {
		if d == nil {
			return nil, formatError("a signature on its own needs References")
		}
		if len(d.signatures(false)) > 0 {
			return nil, unsupported("the document is signed already and another enveloped signature would break that: give References")
		}
		refs = []SignReference{{Transforms: []Transform{{Algorithm: EnvelopedSignature}, {Algorithm: ExclusiveC14N}}}}
	}

	w := &writer{prefix: "ds:"}
	declaration := "xmlns:ds"
	if o.NoPrefix {
		w.prefix, declaration = "", "xmlns"
	}
	w.open("Signature", declaration, Namespace, "Id", o.ID)
	w.open("SignedInfo")
	w.open("CanonicalizationMethod", "Algorithm", o.CanonicalizationMethod)
	w.inclusive(o.InclusivePrefixes)
	w.close("CanonicalizationMethod")
	w.open("SignatureMethod", "Algorithm", uri)
	w.close("SignatureMethod")
	// EdDSA fixes the hash of the signature but not of the references.
	hash := signer.Hash
	if hash == 0 {
		if hash = s.hash; hash == 0 {
			hash = crypto.SHA512
		}
	}
	for _, r := range refs {
		if err := w.reference(r, hash, o.Policy); err != nil {
			return nil, err
		}
	}
	w.close("SignedInfo")
	w.open("SignatureValue")
	w.close("SignatureValue")
	if der := signer.certificate(); der != nil {
		w.open("KeyInfo")
		w.open("X509Data")
		list := [][]byte{der}
		for _, c := range signer.Chain {
			list = append(list, c.Raw)
		}
		for _, c := range signer.PKIXChain {
			list = append(list, c.Raw)
		}
		for _, c := range list {
			w.open("X509Certificate")
			w.b = base64.StdEncoding.AppendEncode(w.b, c)
			w.close("X509Certificate")
		}
		w.close("X509Data")
		w.close("KeyInfo")
	}
	for _, obj := range o.Objects {
		w.open("Object", "Id", obj.ID, "MimeType", obj.MimeType, "Encoding", obj.Encoding)
		if len(obj.Manifest) > 0 {
			w.open("Manifest", "Id", obj.ManifestID)
			for _, r := range obj.Manifest {
				if err := w.reference(r, hash, o.Policy); err != nil {
					return nil, err
				}
			}
			w.close("Manifest")
		}
		w.close("Object")
	}
	w.close("Signature")

	// Put the empty signature in place.
	var doc *Document
	start := 0
	if d == nil {
		if !o.Parent.IsZero() {
			return nil, formatError("there is no document for Parent")
		}
		if doc, err = Parse(w.b, Limits{}); err != nil {
			return nil, err
		}
	} else {
		parent := o.Parent.node
		if parent == nil {
			parent = d.tree.Root
		} else if o.Parent.doc != d {
			return nil, formatError("Parent is not an element of this document")
		}
		var starts func(int) int
		if doc, starts, err = d.splice([]insertion{{parent, w.b}}); err != nil {
			return nil, err
		}
		start = starts(parent.ContentEnd)
		if doc.tree.Source[start] == '>' {
			start++
		}
	}

	b := &builder{doc: doc, start: start, opts: &o}
	// What the caller wrote goes in next, so that it can be referred to.
	if err := b.fragments(refs); err != nil {
		return nil, err
	}
	// Manifests are digested before SignedInfo, which may cover them.
	if err := b.digests(refs); err != nil {
		return nil, err
	}
	sig := b.doc.at(start)
	info, _ := children(sig)
	m, _ := method(o.CanonicalizationMethod, o.InclusivePrefixes)
	budget := b.doc.limits.MaxDigested
	signed, err := b.doc.tree.Canonicalize(xmltree.Subset{Apex: info[0]}, m, &budget)
	if err != nil {
		return nil, err
	}
	return &Prepared{doc: b.doc, start: start, signedInfo: signed, scheme: s, public: pub, value: info[1]}, nil
}

// builder fills in a new signature.
type builder struct {
	doc   *Document
	start int
	opts  *SignOptions
}

// parts returns the Reference elements of SignedInfo and of the Manifests, and
// the Objects, in the order they were written.
func (b *builder) parts() (signed []*xmltree.Node, manifest []*xmltree.Node, objects []*xmltree.Node) {
	kids, _ := children(b.doc.at(b.start))
	info, _ := children(kids[0])
	signed = info[2:]
	objects = kids[len(kids)-len(b.opts.Objects):]
	for i, o := range b.opts.Objects {
		if len(o.Manifest) > 0 {
			// The Manifest is the first child: Content follows it.
			refs, _ := children(objects[i].Children[0])
			manifest = append(manifest, refs...)
		}
	}
	return signed, manifest, objects
}

// fragments adds the Params of the transforms and the Content of the Objects.
func (b *builder) fragments(refs []SignReference) error {
	signed, manifest, objects := b.parts()
	var list []insertion
	params := func(nodes []*xmltree.Node, refs []SignReference) {
		for i, r := range refs {
			kids, _ := children(nodes[i])
			for j, t := range r.Transforms {
				if len(t.Params) > 0 {
					transforms, _ := children(kids[0])
					list = append(list, insertion{transforms[j], t.Params})
				}
			}
		}
	}
	params(signed, refs)
	var entries []SignReference
	for i, o := range b.opts.Objects {
		entries = append(entries, o.Manifest...)
		if len(o.Content) > 0 {
			list = append(list, insertion{objects[i], o.Content})
		}
	}
	params(manifest, entries)
	if len(list) == 0 {
		return nil
	}
	var err error
	b.doc, _, err = b.doc.splice(list)
	return err
}

// digests fills in the DigestValues, reading each reference exactly as
// verification will.
func (b *builder) digests(refs []SignReference) error {
	v := &verifier{limits: b.doc.limits, policy: b.opts.Policy}
	v.opts.Transforms = b.opts.Transforms
	budget := b.doc.limits.MaxDigested

	type done struct {
		sum      []byte
		external bool
		index    int
	}
	var all []done
	fill := func(manifest bool) error {
		signed, entries, _ := b.parts()
		nodes := signed
		if manifest {
			nodes = entries
		}
		v.p = processor{doc: b.doc, resolve: b.opts.Resolver, transforms: b.opts.Transforms, budget: budget}
		var elements []*xmltree.Node
		var values []string
		for i, n := range nodes {
			ref, e := v.parseReference(n)
			if e == nil {
				e = v.checkReference(ref)
			}
			if e != nil {
				return e.err
			}
			got, err := v.p.process(ref, b.doc.at(b.start))
			if err != nil {
				return err
			}
			elements = append(elements, ref.valueNode)
			values = append(values, base64.StdEncoding.EncodeToString(got.sum))
			index := i
			if !manifest {
				index = -1 - i
			}
			all = append(all, done{sum: got.sum, external: got.external, index: index})
		}
		budget = v.p.budget
		// The document is the builder's own until Prepare returns it.
		if len(elements) == 0 || b.doc.tree.Fill(elements, values, b.doc.limits.tree()) {
			return nil
		}
		list := make([]insertion, len(elements))
		for i, n := range elements {
			list[i] = insertion{n, []byte(values[i])}
		}
		var err error
		b.doc, _, err = b.doc.splice(list)
		return err
	}
	if err := fill(true); err != nil {
		return err
	}
	if err := fill(false); err != nil {
		return err
	}

	// A reference that covers a digest filled in after it was read would never
	// verify: read the same-document ones again.
	signed, entries, _ := b.parts()
	v.p = processor{doc: b.doc, transforms: b.opts.Transforms, budget: b.doc.limits.MaxDigested}
	for _, d := range all {
		if d.external {
			continue
		}
		var n *xmltree.Node
		if d.index >= 0 {
			n = entries[d.index]
		} else {
			n = signed[-1-d.index]
		}
		ref, e := v.parseReference(n)
		if e == nil {
			e = v.checkReference(ref)
		}
		if e != nil {
			return e.err
		}
		got, err := v.p.process(ref, b.doc.at(b.start))
		if err != nil {
			return err
		}
		if subtle.ConstantTimeCompare(got.sum, d.sum) != 1 {
			return formatError("a reference covers a digest of its own signature: add the enveloped-signature transform or narrow it")
		}
	}
	return nil
}

// ToSign returns the octets to sign.
func (p *Prepared) ToSign() []byte { return append([]byte(nil), p.signedInfo...) }

// SignerOpts is what to pass to a crypto.Signer: sign the digest of ToSign
// under its HashFunc, with PSS and a salt of the hash's length when it is an
// *rsa.PSSOptions. The hash is zero for Ed25519 and Ed448, which sign ToSign
// itself.
func (p *Prepared) SignerOpts() crypto.SignerOpts {
	switch {
	case p.scheme.eddsa():
		return crypto.Hash(0)
	case p.scheme.kind == kindPSS:
		return &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: p.scheme.hash}
	}
	return p.scheme.hash
}

// Complete puts the signature value in place and returns the signed document.
// An ECDSA value may be in ASN.1 form, as crypto.Signer returns it, or r and s
// of fixed length. A value that does not verify under the signer's public key
// is refused with an error matching onecrypto.ErrTampered.
func (p *Prepared) Complete(signature []byte) (*Document, error) {
	text, err := p.valueText(signature)
	if err != nil {
		return nil, err
	}
	return p.complete(text)
}

func (p *Prepared) complete(text string) (*Document, error) {
	out, _, err := p.doc.splice([]insertion{{p.value, []byte(text)}})
	return out, err
}

// valueText checks a signature value and returns it as SignatureValue holds
// it.
func (p *Prepared) valueText(signature []byte) (string, error) {
	value := signature
	size := 0
	switch k := p.public.(type) {
	case *ecdsa.PublicKey:
		size = (k.Curve.Params().N.BitLen() + 7) / 8
	case *brainpool.PublicKey:
		size = k.Curve().Size()
	}
	if size > 0 {
		var v struct{ R, S *big.Int }
		rest, err := asn1.Unmarshal(signature, &v)
		if err == nil && len(rest) == 0 && v.R.Sign() > 0 && v.S.Sign() > 0 && v.R.BitLen() <= 8*size && v.S.BitLen() <= 8*size {
			value = append(v.R.FillBytes(make([]byte, size)), v.S.FillBytes(make([]byte, size))...)
		}
	}
	if fits, valid := checkSignature(p.scheme, p.signedInfo, value, p.public); !fits || !valid {
		return "", errs.New(errs.ErrTampered, "xmldsig: the signature does not verify under the signer's public key")
	}
	return base64.StdEncoding.EncodeToString(value), nil
}

type preparedState struct {
	Version   int
	Document  []byte
	Signature int
	Public    []byte
}

// MarshalBinary saves the state of a two-phase signature. It holds the
// document and no secret. Store it where only you can change it: whoever
// alters it chooses what gets signed.
func (p *Prepared) MarshalBinary() ([]byte, error) {
	pub, err := pkix.NewPublicKeyInfo(p.public)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(preparedState{1, p.doc.tree.Source, p.start, pub.Raw})
}

// ParsePrepared reads what [Prepared.MarshalBinary] wrote.
func ParsePrepared(data []byte, limits Limits) (*Prepared, error) {
	bad := formatError("malformed signing state")
	if int64(len(data))-4096 > limits.withDefaults().MaxSize {
		return nil, limited("signing state size")
	}
	var s preparedState
	if rest, err := asn1.Unmarshal(data, &s); err != nil || len(rest) != 0 || s.Version != 1 {
		return nil, bad
	}
	info, err := pkix.ParsePublicKeyInfo(s.Public)
	if err != nil {
		return nil, bad
	}
	pub, err := info.Key()
	if err != nil {
		return nil, bad
	}
	d, err := Parse(s.Document, limits)
	if err != nil {
		return nil, err
	}
	n := d.at(s.Signature)
	if !isDS(n, "Signature") {
		return nil, bad
	}
	v := &verifier{limits: d.limits, policy: stdpolicy.Get()}
	sig, e := v.parseSignature(n)
	if e != nil {
		return nil, e.err
	}
	// The scheme follows from the method; the key must fit it.
	signer := Signer{Hash: sig.scheme.hash, PSS: sig.scheme.kind == kindPSS}
	scheme, uri, err := signer.scheme(pub)
	if err != nil || uri != sig.algorithm || len(sig.value) != 0 {
		return nil, bad
	}
	budget := d.limits.MaxDigested
	signed, err := d.tree.Canonicalize(xmltree.Subset{Apex: sig.signedInfo}, sig.method, &budget)
	if err != nil {
		return nil, err
	}
	return &Prepared{doc: d, start: s.Signature, signedInfo: signed, scheme: scheme, public: pub, value: sig.valueNode}, nil
}
