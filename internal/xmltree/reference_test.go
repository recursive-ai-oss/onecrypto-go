package xmltree

import (
	"cmp"
	"encoding/json"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// refCanonicalize is the plain form of Document.Canonicalize, which appends
// to a growing buffer and allocates what each element needs.
func refCanonicalize(d *Document, s Subset, m Method, budget *int64) ([]byte, error) {
	c := &refCanon{set: s, method: m, budget: budget, scope: bindings{m: map[string]string{}}, rendered: bindings{m: map[string]string{}}}
	if s.Apex == nil {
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
		return c.out, nil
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
	if err := c.tree(s.Apex); err != nil {
		return nil, err
	}
	if c.out == nil {
		c.out = []byte{}
	}
	return c.out, nil
}

type refCanon struct {
	set    Subset
	method Method
	out    []byte
	budget *int64
	// charged is how much of out has been taken from the budget.
	charged int
	// scope holds the namespaces in scope; rendered those in scope at the
	// nearest written ancestor, as far as they have been written.
	scope, rendered bindings
}

func (c *refCanon) charge() error {
	*c.budget -= int64(len(c.out)-c.charged) + 1
	c.charged = len(c.out)
	if *c.budget < 0 {
		return limited("canonical output")
	}
	return nil
}

// tree writes an element and what is below it.
func (c *refCanon) tree(root *Node) error {
	var stack []refFrame
	enter := func(n *Node, parentWritten bool) error {
		f := refFrame{n: n, scopeMark: len(c.scope.log), renderedMark: len(c.rendered.log)}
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
				c.out = append(c.out, f.n.QName()...)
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

func (c *refCanon) leaf(n *Node) {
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
func (c *refCanon) startTag(n *Node, orphan bool) {
	c.out = append(c.out, '<')
	c.out = append(c.out, n.QName()...)

	var prefixes []string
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
			c.attribute("xmlns", uri)
		} else {
			c.attribute("xmlns:"+p, uri)
		}
	}

	attrs := n.Attrs
	if orphan && n.Parent != nil && c.method.Algorithm != Exclusive {
		shared := &canon{set: c.set, method: c.method, budget: c.budget}
		attrs = shared.inherit(n)
	}
	sorted := make([]*Attr, len(attrs))
	for i := range attrs {
		sorted[i] = &attrs[i]
	}
	// Canonical XML 1.0 section 2.2: by namespace name, then local name.
	slices.SortFunc(sorted, func(a, b *Attr) int {
		return cmp.Or(strings.Compare(a.Space, b.Space), strings.Compare(a.Local, b.Local))
	})
	for _, a := range sorted {
		c.attribute(qname(a.Prefix, a.Local), a.Value)
	}
	c.out = append(c.out, '>')
}

func (c *refCanon) attribute(name, value string) {
	c.out = append(c.out, ' ')
	c.out = append(c.out, name...)
	c.out = append(c.out, `="`...)
	c.out = escapeAttr(c.out, value)
	c.out = append(c.out, '"')
}

type refFrame struct {
	n            *Node
	next         int
	written      bool
	scopeMark    int
	renderedMark int
}

// testDocuments returns the documents of the test data and some that reach
// what those do not.
func testDocuments(t *testing.T) []string {
	t.Helper()
	docs := []string{
		`<a/>`,
		`<?xml version="1.0"?><?p  d ?><!--c--><a xmlns="urn:a" xmlns:b="urn:b" b:x="1" x="2" Id="a"><b:c xml:lang="en" xml:base="http://e/d/"><d xmlns="" xml:base="../e" Id="d">t&amp;&lt;&gt;&#13;\r\n<![CDATA[<x>]]><?q?></d></b:c><b:e xmlns:b="urn:other" xml:space="preserve" a="&#9;&#10;\t\n&quot;"/><!--z--></a><!--y--><?r s?>`,
		"<p:a xmlns:p='urn:p' xmlns:q='urn:q' a1='1' a2='2' a3='3' a4='4' a5='5' a6='6' a7='7' a8='8' a9='9' p:a1='x' q:a1='y'>\u00e9<q:b xmlns:p='urn:p' xml:id=' i  j '/></p:a>",
		"\xff\xfe<\x00a\x00 \x00b\x00=\x00'\x00\xe9\x00'\x00/\x00>\x00",
		`<?xml version="1.0" encoding="ISO-8859-1"?><a b="` + "\xa9" + `">` + "\xa9</a>",
		"<a>" + strings.Repeat("<b c='d'>text<e/></b>\n", 2000) + "</a>",
	}
	files, err := filepath.Glob("../../xmldsig/testdata/xmlsec1/*.xml")
	if err != nil || len(files) == 0 {
		t.Fatal("no test documents", err)
	}
	for _, name := range files {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		docs = append(docs, string(b))
	}
	return docs
}

func elements(d *Document) (out []*Node) {
	var walk func(*Node)
	walk = func(n *Node) {
		if n.Kind == ElementNode {
			out = append(out, n)
		}
		for _, c := range n.Children {
			walk(c)
		}
	}
	walk(d.Root)
	return out
}

func TestCanonicalizeAgainstReference(t *testing.T) {
	limits := testLimits
	limits.MaxSize, limits.MaxNodes, limits.MaxAttributes = 1<<20, 1<<16, 64
	r := rand.New(rand.NewPCG(1, 2))
	methods := []Method{}
	for _, a := range []Algorithm{C14N10, C14N11, Exclusive} {
		methods = append(methods, Method{Algorithm: a}, Method{Algorithm: a, Comments: true})
	}
	methods = append(methods, Method{Algorithm: Exclusive, Prefixes: []string{"", "b", "ds", "p", "w3c"}})
	var w3c []struct{ Input string }
	readJSON(t, "testdata/w3c-c14n10.json", &w3c)
	docs := testDocuments(t)
	for _, e := range w3c {
		docs = append(docs, e.Input)
	}
	compared := 0
	for _, doc := range docs {
		d, err := Parse([]byte(doc), limits)
		if err != nil {
			// One of the W3C examples needs a document type.
			continue
		}
		all := elements(d)
		sets := []Subset{{}}
		step := max(1, len(all)/12)
		for i := 0; i < len(all); i += step {
			n, other := all[i], all[r.IntN(len(all))]
			sets = append(sets, Subset{Apex: n},
				Subset{Exclude: map[*Node]bool{n: true}},
				Subset{Apex: n, Exclude: map[*Node]bool{other: true}},
				Subset{Apex: n, Omit: func(x *Node) bool { return x == n || x == other }},
				Subset{Omit: func(x *Node) bool { return x == n || x.Parent == other }})
		}
		for i, s := range sets {
			for _, m := range methods {
				for _, limit := range []int64{1 << 24, int64(r.IntN(2*len(doc) + 1))} {
					gotBudget, wantBudget := limit, limit
					got, gotErr := d.Canonicalize(s, m, &gotBudget)
					want, wantErr := refCanonicalize(d, s, m, &wantBudget)
					if !reflect.DeepEqual(got, want) || (gotErr == nil) != (wantErr == nil) || gotBudget != wantBudget {
						t.Fatalf("%.80q set %d %+v: %q %v %d, want %q %v %d", doc, i, m, got, gotErr, gotBudget, want, wantErr, wantBudget)
					}
					compared++
				}
			}
		}
	}
	if compared < 1000 {
		t.Fatal("only", compared)
	}
}

// Fill and Filled must give what reading the new octets gives.
func TestFillAgainstParse(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	limits := testLimits
	limits.MaxSize, limits.MaxNodes, limits.MaxAttributes = 1<<20, 1<<16, 64
	docs := append(testDocuments(t), `<a><v></v><v ></v ><w Id="w"><v xmlns="urn:v"></v></w><v/>x<v></v></a>`)
	filled := 0
	for _, doc := range docs {
		for range 20 {
			d, err := Parse([]byte(doc), limits)
			if err != nil {
				t.Fatal(err)
			}
			var list []*Node
			var values []string
			for _, n := range elements(d) {
				if len(n.Children) == 0 && d.Source[n.ContentEnd] == '<' && r.IntN(2) == 0 {
					list = append(list, n)
					values = append(values, "Ab+/"+strings.Repeat("9", r.IntN(40))+"=")
				}
			}
			r.Shuffle(len(list), func(i, j int) {
				list[i], list[j] = list[j], list[i]
				values[i], values[j] = values[j], values[i]
			})
			out, ok := d.Filled(list, values, limits)
			if !ok || !d.Fill(list, values, limits) || string(out) != string(d.Source) {
				t.Fatalf("%.80q: not filled", doc)
			}
			want, err := Parse(out, limits)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(d, want) {
				t.Fatalf("%.80q: the document differs from the one read", doc)
			}
			filled += len(list)
		}
	}
	if filled == 0 {
		t.Fatal("nothing was filled")
	}
}

func TestFillRefuses(t *testing.T) {
	d, err := Parse([]byte(`<a><v></v><e/><f>x</f></a>`), testLimits)
	if err != nil {
		t.Fatal(err)
	}
	v, e, f := d.Root.Children[0], d.Root.Children[1], d.Root.Children[2]
	small := func(change func(*Limits)) Limits {
		l := testLimits
		change(&l)
		return l
	}
	for name, c := range map[string]struct {
		n     []*Node
		value string
		l     Limits
	}{
		"empty-element tag": {[]*Node{e}, "AA==", testLimits},
		"has content":       {[]*Node{f}, "AA==", testLimits},
		"twice":             {[]*Node{v, v}, "AA==", testLimits},
		"markup":            {[]*Node{v}, "<x/>", testLimits},
		"no value":          {[]*Node{v}, "", testLimits},
		"size":              {[]*Node{v}, "AA==", small(func(l *Limits) { l.MaxSize = int64(len(d.Source)) + 3 })},
		"nodes":             {[]*Node{v}, "AA==", small(func(l *Limits) { l.MaxNodes = d.Nodes })},
		"value length":      {[]*Node{v}, "AAAA", small(func(l *Limits) { l.MaxValue = 3 })},
	} {
		values := slices.Repeat([]string{c.value}, len(c.n))
		if _, ok := d.Filled(c.n, values, c.l); ok || d.Fill(c.n, values, c.l) {
			t.Error(name)
		}
	}
}

func readJSON(t *testing.T, name string, v any) {
	t.Helper()
	data, err := os.ReadFile(name)
	if err == nil {
		err = json.Unmarshal(data, v)
	}
	if err != nil {
		t.Fatal(err)
	}
}
