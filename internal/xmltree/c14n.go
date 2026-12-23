package xmltree

import (
	"cmp"
	"slices"
	"strings"
)

// Algorithm is a canonicalization algorithm.
type Algorithm uint8

// The algorithms.
const (
	C14N10    Algorithm = iota + 1 // Canonical XML 1.0
	C14N11                         // Canonical XML 1.1
	Exclusive                      // Exclusive XML Canonicalization 1.0
)

// Method says how to canonicalize.
type Method struct {
	Algorithm Algorithm
	Comments  bool
	// Prefixes is the InclusiveNamespaces PrefixList of Exclusive, with "" for
	// the default namespace.
	Prefixes []string
}

// Subset is the part of a document to write.
type Subset struct {
	// Apex is the element to write with its descendants, or nil for the whole
	// document.
	Apex *Node
	// Exclude holds elements left out together with their descendants.
	Exclude map[*Node]bool
	// Omit, when set, leaves out an element or text node but not what is below
	// it, which is how Canonical XML describes node-sets with gaps.
	Omit func(*Node) bool
}

// Canonicalize returns the canonical form of a subset. It fails with a limit
// error once the output and the work done would exceed *budget, and takes what
// it used from it.
func (d *Document) Canonicalize(s Subset, m Method, budget *int64) ([]byte, error) {
	c := &canon{set: s, method: m, budget: budget, scope: bindings{m: map[string]string{}}, rendered: bindings{m: map[string]string{}}}
	if s.Apex == nil {
		c.reserve(len(d.Source))
		after := false
		for _, n := range d.Top {
			switch {
			case n.Kind == ElementNode:
				after = true
				if s.Exclude[n] {
					continue
				}
				if err := c.tree(n); err != nil {
					return nil, err
				}
			case n.Kind == CommentNode && !m.Comments:
			default:
				// Canonical XML 1.0 section 2.3: a line feed separates these
				// from the document element.
				if after {
					c.out = append(c.out, '\n')
				}
				c.leaf(n)
				if !after {
					c.out = append(c.out, '\n')
				}
				if err := c.charge(); err != nil {
					return nil, err
				}
			}
		}
		return c.result(nil), nil
	}
	for n := s.Apex; n != nil; n = n.Parent {
		if s.Exclude[n] {
			return []byte{}, nil
		}
	}
	var ancestors []*Node
	for n := s.Apex.Parent; n != nil; n = n.Parent {
		ancestors = append(ancestors, n)
	}
	for _, n := range slices.Backward(ancestors) {
		for _, ns := range n.NS {
			c.scope.set(ns.Prefix, ns.URI)
		}
	}
	c.reserve(s.Apex.End - s.Apex.Start)
	if err := c.tree(s.Apex); err != nil {
		return nil, err
	}
	return c.result([]byte{}), nil
}

// maxReserve bounds the room set aside for output before it is written.
const maxReserve = 64 << 10

// reserve makes room for about as many octets as the source has, which the
// canonical form of a part seldom exceeds.
func (c *canon) reserve(source int) {
	c.out = make([]byte, 0, min(source+source/8+64, maxReserve))
}

// result is the output, or empty when there is none. A subset can be much
// smaller than its source, and callers keep what they get.
func (c *canon) result(empty []byte) []byte {
	switch {
	case len(c.out) == 0:
		return empty
	case cap(c.out) > 2*len(c.out)+512:
		return slices.Clone(c.out)
	}
	return c.out
}

// bindings maps prefixes to namespace names, with a log to leave scopes.
type bindings struct {
	m   map[string]string
	log []NS
}

func (b *bindings) set(prefix, uri string) {
	b.log = append(b.log, NS{prefix, b.m[prefix]})
	b.m[prefix] = uri
}

func (b *bindings) restore(mark int) {
	for len(b.log) > mark {
		old := b.log[len(b.log)-1]
		b.log = b.log[:len(b.log)-1]
		if old.URI == "" {
			delete(b.m, old.Prefix)
		} else {
			b.m[old.Prefix] = old.URI
		}
	}
}

type canon struct {
	set    Subset
	method Method
	out    []byte
	budget *int64
	// charged is how much of out has been taken from the budget.
	charged int
	// scope holds the namespaces in scope; rendered those in scope at the
	// nearest written ancestor, as far as they have been written.
	scope, rendered bindings
	// stack, prefixes and sorted are reused from one element to the next.
	stack    []frame
	prefixes []string
	sorted   []*Attr
}

func (c *canon) charge() error {
	*c.budget -= int64(len(c.out)-c.charged) + 1
	c.charged = len(c.out)
	if *c.budget < 0 {
		return limited("canonical output")
	}
	return nil
}

type frame struct {
	n            *Node
	next         int
	written      bool
	scopeMark    int
	renderedMark int
}

// tree writes an element and what is below it.
func (c *canon) tree(root *Node) error {
	stack := c.stack[:0]
	defer func() { c.stack = stack }()
	enter := func(n *Node, parentWritten bool) error {
		f := frame{n: n, scopeMark: len(c.scope.log), renderedMark: len(c.rendered.log)}
		for _, ns := range n.NS {
			c.scope.set(ns.Prefix, ns.URI)
		}
		if c.set.Omit == nil || !c.set.Omit(n) {
			f.written = true
			c.startTag(n, !parentWritten)
		}
		stack = append(stack, f)
		return c.charge()
	}
	if err := enter(root, false); err != nil {
		return err
	}
	for len(stack) > 0 {
		f := &stack[len(stack)-1]
		if f.next == len(f.n.Children) {
			if f.written {
				c.out = append(c.out, "</"...)
				c.name(f.n.Prefix, f.n.Local)
				c.out = append(c.out, '>')
			}
			c.scope.restore(f.scopeMark)
			c.rendered.restore(f.renderedMark)
			stack = stack[:len(stack)-1]
			if err := c.charge(); err != nil {
				return err
			}
			continue
		}
		child := f.n.Children[f.next]
		f.next++
		switch {
		case child.Kind == ElementNode:
			if !c.set.Exclude[child] {
				if err := enter(child, f.written); err != nil {
					return err
				}
				continue
			}
		case !f.written:
		case child.Kind == TextNode:
			if c.set.Omit == nil || !c.set.Omit(child) {
				c.leaf(child)
			}
		case child.Kind == PINode || c.method.Comments:
			c.leaf(child)
		}
		if err := c.charge(); err != nil {
			return err
		}
	}
	return nil
}

func (c *canon) leaf(n *Node) {
	switch n.Kind {
	case TextNode:
		c.out = escapeText(c.out, n.Data)
	case CommentNode:
		c.out = append(c.out, "<!--"...)
		c.out = append(c.out, n.Data...)
		c.out = append(c.out, "-->"...)
	case PINode:
		c.out = append(c.out, "<?"...)
		c.out = append(c.out, n.Local...)
		if data := strings.TrimLeft(n.Data, " \t\r\n"); data != "" {
			c.out = append(c.out, ' ')
			c.out = append(c.out, data...)
		}
		c.out = append(c.out, "?>"...)
	}
}

// startTag writes the tag of an element. orphan means its parent is not
// written.
func (c *canon) startTag(n *Node, orphan bool) {
	c.out = append(c.out, '<')
	c.name(n.Prefix, n.Local)

	prefixes := c.prefixes[:0]
	switch {
	case c.method.Algorithm == Exclusive:
		// Exclusive section 3: the prefixes the element visibly utilizes, and
		// the listed ones, which are treated as inclusive.
		prefixes = append(prefixes, n.Prefix)
		for _, a := range n.Attrs {
			if a.Prefix != "" {
				prefixes = append(prefixes, a.Prefix)
			}
		}
		// A listed binding was written at the first element written, and
		// changes below it only where an element declares it. Looking at no
		// more than that keeps the cost of a long list from being paid at
		// every element.
		if orphan {
			prefixes = append(prefixes, c.method.Prefixes...)
		} else {
			for _, ns := range n.NS {
				if slices.Contains(c.method.Prefixes, ns.Prefix) {
					prefixes = append(prefixes, ns.Prefix)
				}
			}
		}
	case orphan:
		// Every namespace in scope is written unless the nearest written
		// ancestor already has it.
		prefixes = append(prefixes, "")
		for p := range c.scope.m {
			prefixes = append(prefixes, p)
		}
	default:
		for _, ns := range n.NS {
			prefixes = append(prefixes, ns.Prefix)
		}
	}
	slices.Sort(prefixes)
	for _, p := range slices.Compact(prefixes) {
		if p == "xml" {
			continue
		}
		uri := c.scope.m[p]
		if uri == c.rendered.m[p] || uri == "" && p != "" {
			continue
		}
		c.rendered.set(p, uri)
		if p == "" {
			c.attribute("", "xmlns", uri)
		} else {
			c.attribute("xmlns", p, uri)
		}
	}
	c.prefixes = prefixes

	attrs := n.Attrs
	if orphan && n.Parent != nil && c.method.Algorithm != Exclusive {
		attrs = c.inherit(n)
	}
	sorted := c.sorted[:0]
	for i := range attrs {
		sorted = append(sorted, &attrs[i])
	}
	c.sorted = sorted
	// Canonical XML 1.0 section 2.2: by namespace name, then local name.
	slices.SortFunc(sorted, func(a, b *Attr) int {
		return cmp.Or(strings.Compare(a.Space, b.Space), strings.Compare(a.Local, b.Local))
	})
	for _, a := range sorted {
		c.attribute(a.Prefix, a.Local, a.Value)
	}
	c.out = append(c.out, '>')
}

// inherit returns the attributes of an element whose ancestors are left out,
// with what it takes from their xml namespace attributes (Canonical XML 1.0
// section 2.4, 1.1 section 2.4).
func (c *canon) inherit(n *Node) []Attr {
	attrs := slices.Clone(n.Attrs)
	has := map[string]bool{}
	for _, a := range n.Attrs {
		if a.Space == XMLNamespace {
			has[a.Local] = true
		}
	}
	v11 := c.method.Algorithm == C14N11
	for p := n.Parent; p != nil; p = p.Parent {
		for _, a := range p.Attrs {
			if a.Space != XMLNamespace || has[a.Local] || v11 && a.Local != "lang" && a.Local != "space" {
				continue
			}
			has[a.Local] = true
			attrs = append(attrs, a)
		}
	}
	if !v11 {
		return attrs
	}
	// xml:base of the ancestors left out next to the element is folded into
	// its own.
	var bases []string // innermost first
	for p := n.Parent; p != nil && c.omitted(p); p = p.Parent {
		if v, ok := xmlBase(p); ok {
			bases = append(bases, v)
		}
	}
	if len(bases) == 0 {
		return attrs
	}
	value, own := xmlBase(n)
	if !own {
		value, bases = bases[0], bases[1:]
	}
	size := len(value)
	for _, b := range bases {
		value = joinURI(b, value)
		// Charged as work: each join rereads the value built so far.
		size += len(value)
		if int64(size) > *c.budget {
			break
		}
	}
	*c.budget -= int64(size)
	attrs = slices.DeleteFunc(attrs, func(a Attr) bool { return a.Space == XMLNamespace && a.Local == "base" })
	if value != "" {
		attrs = append(attrs, Attr{Prefix: "xml", Local: "base", Space: XMLNamespace, Value: value})
	}
	return attrs
}

func (c *canon) omitted(n *Node) bool {
	return c.set.Apex != nil && !n.Within(c.set.Apex) || c.set.Omit != nil && c.set.Omit(n)
}

func xmlBase(n *Node) (string, bool) {
	for _, a := range n.Attrs {
		if a.Space == XMLNamespace && a.Local == "base" {
			return a.Value, true
		}
	}
	return "", false
}

// name writes a qualified name.
func (c *canon) name(prefix, local string) {
	if prefix != "" {
		c.out = append(append(c.out, prefix...), ':')
	}
	c.out = append(c.out, local...)
}

func (c *canon) attribute(prefix, local, value string) {
	c.out = append(c.out, ' ')
	c.name(prefix, local)
	c.out = append(c.out, `="`...)
	c.out = escapeAttr(c.out, value)
	c.out = append(c.out, '"')
}

// The escapes of Canonical XML 1.0 section 2.3.
func escapeText(out []byte, s string) []byte {
	last := 0
	for i := 0; i < len(s); i++ {
		var r string
		switch s[i] {
		case '&':
			r = "&amp;"
		case '<':
			r = "&lt;"
		case '>':
			r = "&gt;"
		case '\r':
			r = "&#xD;"
		default:
			continue
		}
		out = append(append(out, s[last:i]...), r...)
		last = i + 1
	}
	return append(out, s[last:]...)
}

func escapeAttr(out []byte, s string) []byte {
	last := 0
	for i := 0; i < len(s); i++ {
		var r string
		switch s[i] {
		case '&':
			r = "&amp;"
		case '<':
			r = "&lt;"
		case '"':
			r = "&quot;"
		case '\t':
			r = "&#x9;"
		case '\n':
			r = "&#xA;"
		case '\r':
			r = "&#xD;"
		default:
			continue
		}
		out = append(append(out, s[last:i]...), r...)
		last = i + 1
	}
	return append(out, s[last:]...)
}

// EscapeText appends s as canonical character data.
func EscapeText(out []byte, s string) []byte { return escapeText(out, s) }

// EscapeAttr appends s as a canonical attribute value in double quotes, without
// the quotes.
func EscapeAttr(out []byte, s string) []byte { return escapeAttr(out, s) }
