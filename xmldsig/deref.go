package xmldsig

import (
	"bytes"
	"encoding/base64"
	"hash"
	"io"
	"math"
	"strings"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/xmltree"
)

// TransformFunc is a transform the library does not implement, such as the
// Relationships Transform of Open Packaging Conventions. It gets the
// ds:Transform element, for its parameters, and the octets to transform; a
// node-set reaches it in Canonical XML 1.0 form (XML Signature 1.1 section
// 4.4.3.2). It must not modify input. What it returns is what is digested, so
// it must depend on nothing but its arguments.
type TransformFunc func(transform Element, input []byte) ([]byte, error)

// External is the content of an external reference. Set exactly one field.
type External struct {
	// Data is the whole content. It is not copied.
	Data []byte
	// Stream is read to its end. A reference without transforms is digested as
	// it is read, in constant memory, and its Reference has no Data: make sure
	// that what you use is what was read here, for example with
	// io.TeeReader.
	Stream io.Reader
}

// Resolver returns the content a reference URI names, exactly as written in
// the signature. It decides what a URI may reach: the library opens no files
// and no connections itself. It may be called before the signature is known to
// be trusted.
//
// A signature over data in its own document never asks the resolver, so a nil
// error from [Verify] does not say that the caller's file was signed. To check
// that, look in each signature relied on for a [Reference] with External set
// and the file's URI, and have the resolver return that file for that URI, as
// the example does. With transforms, what is signed is their output.
type Resolver func(uri string) (External, error)

// nodeSet is a part of the document a same-document reference selects.
type nodeSet struct {
	apex     *xmltree.Node // nil for the whole document
	exclude  map[*xmltree.Node]bool
	comments bool
}

// empty reports whether nothing is left of the document under root.
func (s *nodeSet) empty(root *xmltree.Node) bool {
	if s.apex != nil {
		root = s.apex
	}
	for n := root; n != nil; n = n.Parent {
		if s.exclude[n] {
			return true
		}
	}
	return false
}

// target resolves a same-document URI (XML Signature 1.1 section 4.4.3.3).
func (d *Document) target(uri string) (*nodeSet, error) {
	switch {
	case uri == "":
		return &nodeSet{}, nil
	case uri == "#xpointer(/)":
		return &nodeSet{comments: true}, nil
	}
	id, comments := uri[1:], false
	if rest, ok := strings.CutPrefix(id, "xpointer(id("); ok {
		rest, ok = strings.CutSuffix(rest, "))")
		if !ok || len(rest) < 2 || rest[0] != '\'' && rest[0] != '"' || rest[len(rest)-1] != rest[0] {
			return nil, unsupported("XPointer expression not supported")
		}
		id, comments = rest[1:len(rest)-1], true
	} else if strings.ContainsAny(id, "()") {
		return nil, unsupported("XPointer expression not supported")
	}
	n := d.tree.IDs[id]
	if n == nil || id == "" {
		return nil, formatError("a reference names an ID that no element has")
	}
	return &nodeSet{apex: n, comments: comments}, nil
}

// processor runs the reference processing model for one document.
type processor struct {
	doc        *Document
	resolve    Resolver
	transforms map[string]TransformFunc
	// budget is what is left of Limits.MaxDigested.
	budget int64
	// signatureElements is computed once, for XPath Filter 2.0.
	signatureElements []*xmltree.Node
}

// dereferenced is the outcome of one reference.
type dereferenced struct {
	// set is the node-set of a same-document reference whose transforms keep
	// its nodes, and nil when the digested octets no longer stand for them.
	set *nodeSet
	// nodes is the node-set that was canonicalized implicitly at the end.
	nodes    *nodeSet
	external bool
	data     []byte // nil when streamed
	size     int64
	sum      []byte
}

func (p *processor) charge(n int) error {
	p.budget -= int64(n)
	if p.budget < 0 {
		return limited("digested octets")
	}
	return nil
}

func (p *processor) canonicalize(s *nodeSet, m xmltree.Method) ([]byte, error) {
	m.Comments = m.Comments && s.comments
	return p.doc.tree.Canonicalize(xmltree.Subset{Apex: s.apex, Exclude: s.exclude}, m, &p.budget)
}

var implicitC14N = xmltree.Method{Algorithm: xmltree.C14N10}

// process applies the transforms of a reference and digests the result.
// signature is the Signature element the reference belongs to.
func (p *processor) process(r *reference, signature *xmltree.Node) (*dereferenced, error) {
	h := r.hash.New()
	out := &dereferenced{}
	var set *nodeSet
	var octets []byte
	if r.uri == "" || r.uri[0] == '#' {
		s, err := p.doc.target(r.uri)
		if err != nil {
			return nil, err
		}
		set, out.set = s, s
		s.exclude = map[*xmltree.Node]bool{}
	} else {
		out.external = true
		if p.resolve == nil {
			return nil, unsupported("external reference and no resolver")
		}
		e, err := p.resolve(r.uri)
		if err != nil {
			return nil, errs.Wrap(errs.ErrUnsupported, "xmldsig: external reference not resolved", err)
		}
		switch {
		case (e.Data == nil) == (e.Stream == nil):
			// Nothing at all must not pass for empty content.
			return nil, unsupported("the resolver must return Data or Stream")
		case e.Stream != nil && len(r.transforms) == 0:
			return p.stream(h, e.Stream, out)
		case e.Stream != nil:
			var b bytes.Buffer
			n, err := b.ReadFrom(io.LimitReader(e.Stream, oneMore(p.doc.limits.MaxSize)))
			if err != nil {
				return nil, err
			}
			if n > p.doc.limits.MaxSize {
				return nil, limited("external content size")
			}
			octets = b.Bytes()
		default:
			octets = e.Data
		}
		if err := p.charge(len(octets)); err != nil {
			return nil, err
		}
	}

	for _, t := range r.transforms {
		var err error
		switch {
		case t.algorithm == EnvelopedSignature:
			if set == nil || signature == nil {
				return nil, unsupported("the enveloped-signature transform needs a node-set of the signature's document")
			}
			set.exclude[signature] = true
		case t.algorithm == XPathFilter2:
			if set == nil {
				return nil, unsupported("the XPath filter needs a node-set of the signature's document")
			}
			if p.signatureElements == nil {
				p.signatureElements = p.doc.signatures(false)
			}
			if err = p.charge(len(p.signatureElements)); err != nil {
				return nil, err
			}
			for _, n := range p.signatureElements {
				set.exclude[n] = true
			}
		case t.algorithm == Base64:
			var text []byte
			if set != nil {
				text, err = p.stringValue(set)
				set, out.set = nil, nil
			} else {
				text = octets
				out.set = nil
			}
			if err == nil {
				octets, err = decodeBase64(string(text))
			}
		case t.method.Algorithm != 0:
			if set == nil {
				if err = p.charge(len(octets)); err != nil {
					return nil, err
				}
				var x *xmltree.Document
				if x, err = xmltree.Parse(octets, p.doc.limits.tree()); err != nil {
					return nil, err
				}
				octets, err = x.Canonicalize(xmltree.Subset{}, t.method, &p.budget)
			} else {
				octets, err = p.canonicalize(set, t.method)
				set = nil
			}
		default:
			f := p.transforms[t.algorithm]
			if f == nil {
				return nil, unsupported("transform not supported")
			}
			if set != nil {
				if octets, err = p.canonicalize(set, implicitC14N); err != nil {
					return nil, err
				}
				set = nil
			}
			out.set = nil
			octets, err = f(p.doc.element(t.node), octets)
			if err != nil {
				return nil, errs.Wrap(errs.ErrFormat, "xmldsig: transform failed", err)
			}
			err = p.charge(len(octets))
		}
		if err != nil {
			return nil, err
		}
	}
	if out.set != nil && out.set.empty(p.doc.tree.Root) {
		return nil, formatError("a reference selects nothing")
	}
	if set != nil {
		out.nodes = set
		var err error
		if octets, err = p.canonicalize(set, implicitC14N); err != nil {
			return nil, err
		}
	}
	h.Write(octets)
	out.data, out.size, out.sum = octets, int64(len(octets)), h.Sum(nil)
	return out, nil
}

func (p *processor) stream(h hash.Hash, r io.Reader, out *dereferenced) (*dereferenced, error) {
	n, err := io.Copy(h, io.LimitReader(r, oneMore(p.budget)))
	if err != nil {
		return nil, err
	}
	if n > p.budget {
		return nil, limited("digested octets")
	}
	p.budget -= n
	out.size, out.sum = n, h.Sum(nil)
	return out, nil
}

// oneMore is the octet past a limit that shows it was exceeded.
func oneMore(limit int64) int64 {
	if limit < math.MaxInt64 {
		limit++
	}
	return limit
}

// stringValue concatenates the text of a node-set.
func (p *processor) stringValue(s *nodeSet) ([]byte, error) {
	root := s.apex
	if root == nil {
		root = p.doc.tree.Root
	}
	var b []byte
	stack := []*xmltree.Node{root}
	if s.empty(p.doc.tree.Root) {
		stack = nil
	}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if n.Kind == xmltree.TextNode {
			b = append(b, n.Data...)
		}
		if err := p.charge(len(n.Data) + 1); err != nil {
			return nil, err
		}
		for i := len(n.Children) - 1; i >= 0; i-- {
			if c := n.Children[i]; !s.exclude[c] {
				stack = append(stack, c)
			}
		}
	}
	return b, nil
}

// decodeBase64 reads base64Binary: XML white space may appear anywhere.
func decodeBase64(s string) ([]byte, error) {
	s = strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, s)
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, formatError("malformed base64")
	}
	return b, nil
}
