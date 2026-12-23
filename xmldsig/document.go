// Package xmldsig signs and verifies XML signatures (W3C XML Signature 1.1) and
// canonicalizes XML (Canonical XML 1.0 and 1.1, Exclusive XML Canonicalization
// 1.0).
//
// # Documents
//
// [Parse] reads a document once into a read-only tree. The reader is strict:
// document type declarations, and with them all entities but the predefined
// ones, relative namespace names and two elements with one ID are refused. The
// attributes named Id and ID without a prefix, and xml:id, are the IDs; the
// spaces of an xml:id are normalized as xml:id 1.0 says.
// [Document.Bytes] is the document in UTF-8; signing and [Document.Insert] add
// to these octets and change nothing else.
//
// # Verifying
//
// A valid signature says that certain elements and external resources are as
// the signer saw them. It says nothing about the rest of the document, which an
// attacker can arrange freely around the signed parts (signature wrapping).
// Read what you rely on from [Reference.Element] or [Reference.Data], never by
// searching the document again, or name it in [VerifyOptions].MustCover. Do not
// read them again from the raw bytes, with this or another parser: content can
// be put inside a Signature element without breaking it, and
// [Element.Contains] is not a test of what is signed.
//
// Two questions are answered separately: is each signature sound, and whose is
// it. [Verify] returns a nil error only when every signature is sound and each
// was made with one of [VerifyOptions].Keys or chains to one of
// [VerifyOptions].Roots. Set [VerifyOptions].SignatureOnly to ask the first
// question alone. KeyInfo is only a hint about which key to try. A chain needs
// revocation data in [VerifyOptions].CRLs or OCSP unless
// [VerifyOptions].AllowUnknownRevocation is set; what the document carries is
// not read. Any extended key usage passes unless [VerifyOptions].KeyUsages
// says otherwise, so give Roots that are meant for signing documents, and no
// signed statement of which certificate was meant is asked for. Package ades
// reads the revocation data of a signature and checks its signer's
// certificate.
//
// Nothing is ever fetched from a URI: external references are read through a
// [Resolver] that the caller supplies, or fail. Its URIs are chosen by whoever
// made the document.
package xmldsig

import (
	"encoding/xml"
	"slices"
	"strings"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/xmltree"
)

// Namespace is the XML Signature namespace.
const Namespace = "http://www.w3.org/2000/09/xmldsig#"

// The canonicalization methods.
const (
	C14N10                = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
	C14N10WithComments    = C14N10 + "#WithComments"
	C14N11                = "http://www.w3.org/2006/12/xml-c14n11"
	C14N11WithComments    = C14N11 + "#WithComments"
	ExclusiveC14N         = "http://www.w3.org/2001/10/xml-exc-c14n#"
	ExclusiveWithComments = ExclusiveC14N + "WithComments"
)

// Limits bounds the work done on untrusted input. A zero field means the
// default given beside it.
type Limits struct {
	// MaxSize is the most octets of a document or an external resource.
	// Default 64 MiB.
	MaxSize int64
	// MaxDepth is the deepest element nesting. Default 256.
	MaxDepth int
	// MaxNodes is the most elements, attributes, namespace declarations, text
	// runs, comments and processing instructions of a document. Default
	// 2,000,000.
	MaxNodes int
	// MaxAttributes is the most attributes and namespace declarations of one
	// element. Default 256.
	MaxAttributes int
	// MaxSignatures is the most signatures one call verifies. Default 64.
	MaxSignatures int
	// MaxReferences is the most references of one SignedInfo. Default 512;
	// raise it for packages that list each of very many files there.
	MaxReferences int
	// MaxManifestReferences is the most Manifest entries one call verifies.
	// Default 10,000.
	MaxManifestReferences int
	// MaxTransforms is the most transforms of one reference. Default 8.
	MaxTransforms int
	// MaxNamespaces is the most namespace declarations of a document. Default
	// 10,000.
	MaxNamespaces int
	// MaxValueLength is the most characters of one attribute value, text run,
	// comment or processing instruction. Default 32 Mi.
	MaxValueLength int
	// MaxPrefixes is the most prefixes of one InclusiveNamespaces list of a
	// signature being verified. Default 64.
	MaxPrefixes int
	// AllowDuplicateIDs accepts a document in which two elements carry one ID.
	// It is not a limit: it relaxes the reader for documents that are wrong in
	// a part no signature names. A reference to such an ID still fails, and
	// ElementByID does not find it.
	AllowDuplicateIDs bool
	// MaxDigested bounds the canonical and digested octets of one call, all
	// references together. Default 1 GiB.
	MaxDigested int64
}

func (l Limits) withDefaults() Limits {
	def := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&l.MaxDepth, 256)
	def(&l.MaxNodes, 2_000_000)
	def(&l.MaxAttributes, 256)
	def(&l.MaxSignatures, 64)
	def(&l.MaxReferences, 512)
	def(&l.MaxManifestReferences, 10_000)
	def(&l.MaxTransforms, 8)
	def(&l.MaxNamespaces, 10_000)
	def(&l.MaxValueLength, 32<<20)
	def(&l.MaxPrefixes, 64)
	if l.MaxSize <= 0 {
		l.MaxSize = 64 << 20
	}
	if l.MaxDigested <= 0 {
		l.MaxDigested = 1 << 30
	}
	return l
}

const (
	maxBindings  = 1024
	maxURILength = 4096
)

func (l Limits) tree() xmltree.Limits {
	return xmltree.Limits{MaxSize: l.MaxSize, MaxDepth: l.MaxDepth, MaxNodes: l.MaxNodes,
		MaxAttributes: l.MaxAttributes, MaxBindings: maxBindings, MaxURILength: maxURILength,
		MaxNamespaces: l.MaxNamespaces, MaxValue: l.MaxValueLength, AllowDuplicateIDs: l.AllowDuplicateIDs}
}

func formatError(msg string) error { return errs.New(errs.ErrFormat, "xmldsig: "+msg) }
func unsupported(msg string) error { return errs.New(errs.ErrUnsupported, "xmldsig: "+msg) }
func limited(what string) error    { return errs.New(errs.ErrLimit, "xmldsig: "+what+" limit exceeded") }

// Document is a parsed XML document. It is immutable and safe for concurrent
// use.
type Document struct {
	tree   *xmltree.Document
	limits Limits
}

// Parse reads a document in UTF-8, UTF-16 with a byte order mark, ISO-8859-1
// or US-ASCII. It copies data.
func Parse(data []byte, limits Limits) (*Document, error) {
	limits = limits.withDefaults()
	t, err := xmltree.Parse(data, limits.tree())
	if err != nil {
		return nil, err
	}
	return &Document{tree: t, limits: limits}, nil
}

// Bytes returns the document in UTF-8.
func (d *Document) Bytes() []byte { return slices.Clone(d.tree.Source) }

// Root returns the document element.
func (d *Document) Root() Element { return d.element(d.tree.Root) }

// ElementByID returns the element with the ID.
func (d *Document) ElementByID(id string) (Element, bool) {
	n := d.tree.IDs[id]
	return d.element(n), n != nil
}

// Signatures returns the Signature elements of the document, in document order,
// leaving out those inside another signature, such as countersignatures.
func (d *Document) Signatures() []Element {
	var out []Element
	for _, n := range d.signatures(false) {
		out = append(out, d.element(n))
	}
	return out
}

func isDS(n *xmltree.Node, local string) bool {
	return n != nil && n.Kind == xmltree.ElementNode && n.Local == local && n.Space == Namespace
}

// signatures lists the Signature elements, with those nested in another one
// only when nested is true.
func (d *Document) signatures(nested bool) []*xmltree.Node {
	var out []*xmltree.Node
	stack := []*xmltree.Node{d.tree.Root}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if isDS(n, "Signature") {
			out = append(out, n)
			if !nested {
				continue
			}
		}
		for _, c := range slices.Backward(n.Children) {
			if c.Kind == xmltree.ElementNode {
				stack = append(stack, c)
			}
		}
	}
	return out
}

func method(uri string, prefixes []string) (xmltree.Method, error) {
	var m xmltree.Method
	switch uri {
	case C14N10, C14N10WithComments:
		m.Algorithm = xmltree.C14N10
	case C14N11, C14N11WithComments:
		m.Algorithm = xmltree.C14N11
	case ExclusiveC14N, ExclusiveWithComments:
		m.Algorithm = xmltree.Exclusive
	default:
		return m, unsupported("canonicalization method not supported")
	}
	m.Comments = strings.HasSuffix(uri, "WithComments")
	if len(prefixes) > 0 {
		if m.Algorithm != xmltree.Exclusive {
			return m, formatError("InclusiveNamespaces applies to exclusive canonicalization only")
		}
		for _, p := range prefixes {
			if p == "#default" {
				p = ""
			}
			m.Prefixes = append(m.Prefixes, p)
		}
	}
	return m, nil
}

// Canonicalize returns the canonical form of the whole document.
// inclusivePrefixes is the InclusiveNamespaces PrefixList of exclusive
// canonicalization, with "#default" for the default namespace.
func (d *Document) Canonicalize(methodURI string, inclusivePrefixes ...string) ([]byte, error) {
	m, err := method(methodURI, inclusivePrefixes)
	if err != nil {
		return nil, err
	}
	budget := d.limits.MaxDigested
	return d.tree.Canonicalize(xmltree.Subset{}, m, &budget)
}

// Element is a read-only view of an element. The zero value is no element.
//
// An Element taken from a [Reference] shows only what that reference signs:
// elements its transforms remove are not among its descendants, and there is no
// way from it to the rest of the document.
type Element struct {
	doc  *Document
	node *xmltree.Node
	view *view
}

// view is what a reference left out.
type view struct{ hidden map[*xmltree.Node]bool }

func (d *Document) element(n *xmltree.Node) Element {
	if n == nil {
		return Element{}
	}
	return Element{doc: d, node: n}
}

// IsZero reports whether e is no element.
func (e Element) IsZero() bool { return e.node == nil }

// Name returns the namespace name and local name of the element.
func (e Element) Name() xml.Name {
	if e.node == nil {
		return xml.Name{}
	}
	return xml.Name{Space: e.node.Space, Local: e.node.Local}
}

// Attr returns the value of the attribute with the namespace name, empty for an
// attribute without a prefix, and the local name. Namespace declarations are
// not attributes; see [Element.Namespace].
func (e Element) Attr(space, local string) (string, bool) {
	if e.node != nil {
		for _, a := range e.node.Attrs {
			if a.Space == space && a.Local == local {
				return a.Value, true
			}
		}
	}
	return "", false
}

// Attrs returns the attributes in document order.
func (e Element) Attrs() []xml.Attr {
	if e.node == nil {
		return nil
	}
	out := make([]xml.Attr, len(e.node.Attrs))
	for i, a := range e.node.Attrs {
		out[i] = xml.Attr{Name: xml.Name{Space: a.Space, Local: a.Local}, Value: a.Value}
	}
	return out
}

// ID returns the value of the element's ID attribute, or "".
func (e Element) ID() string {
	if e.node != nil {
		for i := range e.node.Attrs {
			if xmltree.IsID(&e.node.Attrs[i]) {
				return xmltree.IDValue(&e.node.Attrs[i])
			}
		}
	}
	return ""
}

// Namespace returns the namespace name bound to prefix here, "" being the
// default namespace, for names that appear in content. With exclusive
// canonicalization a signature covers only the bindings that element and
// attribute names use and those listed as inclusive.
func (e Element) Namespace(prefix string) (string, bool) {
	if e.node == nil {
		return "", false
	}
	return e.node.Lookup(prefix)
}

func (e Element) hidden(n *xmltree.Node) bool { return e.view != nil && e.view.hidden[n] }

// Children returns the child elements in document order.
func (e Element) Children() []Element {
	if e.node == nil {
		return nil
	}
	var out []Element
	for _, c := range e.node.Children {
		if c.Kind == xmltree.ElementNode && !e.hidden(c) {
			out = append(out, Element{e.doc, c, e.view})
		}
	}
	return out
}

// Child returns the first child element with the name.
func (e Element) Child(space, local string) (Element, bool) {
	if e.node != nil {
		for _, c := range e.node.Children {
			if c.Kind == xmltree.ElementNode && c.Space == space && c.Local == local && !e.hidden(c) {
				return Element{e.doc, c, e.view}, true
			}
		}
	}
	return Element{}, false
}

// Text returns the string value of the element: all the text below it, in
// order. Comments and processing instructions do not split or shorten it.
func (e Element) Text() string {
	if e.node == nil {
		return ""
	}
	var b strings.Builder
	stack := []*xmltree.Node{e.node}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if n.Kind == xmltree.TextNode {
			b.WriteString(n.Data)
		}
		for _, c := range slices.Backward(n.Children) {
			if !e.hidden(c) {
				stack = append(stack, c)
			}
		}
	}
	return b.String()
}

// Same reports whether e and f are the same element of the same parsed
// document.
func (e Element) Same(f Element) bool { return e.node != nil && e.node == f.node }

// Contains reports whether f is e or one of its descendants. In an Element
// from a [Reference], what its transforms remove is not contained. It is not a
// test of what a signature signs: see [Signature.Covers].
func (e Element) Contains(f Element) bool {
	if e.node == nil {
		return false
	}
	for n := f.node; n != nil; n = n.Parent {
		if e.hidden(n) {
			return false
		}
		if n == e.node {
			return true
		}
	}
	return false
}

// Canonicalize returns the canonical form of the element and its descendants,
// taken as a document subset. See [Document.Canonicalize].
func (e Element) Canonicalize(methodURI string, inclusivePrefixes ...string) ([]byte, error) {
	m, err := method(methodURI, inclusivePrefixes)
	if err != nil {
		return nil, err
	}
	if e.node == nil {
		return nil, formatError("no element")
	}
	s := xmltree.Subset{Apex: e.node}
	if e.view != nil {
		s.Exclude = e.view.hidden
	}
	budget := e.doc.limits.MaxDigested
	return e.doc.tree.Canonicalize(s, m, &budget)
}
