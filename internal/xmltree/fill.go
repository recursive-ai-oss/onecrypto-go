package xmltree

import (
	"cmp"
	"slices"
)

// Signing puts digests and a signature value, both base64, into elements that
// are still empty. Such text cannot change how the rest of the document reads,
// so it can be added without reading the document again.

// filling is a plan to add text to elements.
type filling struct {
	at []int // indexes into the elements, in document order
	// pos[i] is where the text of at[i] goes in the old source, and grown[i]
	// how much longer the source is once it is there.
	pos, grown []int
	source     []byte
}

func (d *Document) plan(elements []*Node, values []string, l Limits) (filling, bool) {
	var f filling
	if len(elements) != len(values) || d.Nodes+len(elements) > l.MaxNodes {
		return f, false
	}
	for i, n := range elements {
		// "<a/>" has no place for text.
		if n.Kind != ElementNode || len(n.Children) != 0 || d.Source[n.ContentEnd] != '<' || !isBase64(values[i]) {
			return f, false
		}
		if l.MaxValue > 0 && len(values[i]) > l.MaxValue {
			return f, false
		}
		f.at = append(f.at, i)
	}
	slices.SortFunc(f.at, func(a, b int) int { return cmp.Compare(elements[a].ContentEnd, elements[b].ContentEnd) })
	size := len(d.Source)
	for _, i := range f.at {
		size += len(values[i])
	}
	if int64(size) > l.MaxSize {
		return f, false
	}
	f.source = make([]byte, 0, size)
	at, grown := 0, 0
	for _, i := range f.at {
		pos := elements[i].ContentEnd
		if n := len(f.pos); n > 0 && f.pos[n-1] == pos {
			return f, false
		}
		f.source = append(f.source, d.Source[at:pos]...)
		f.source = append(f.source, values[i]...)
		at, grown = pos, grown+len(values[i])
		f.pos, f.grown = append(f.pos, pos), append(f.grown, grown)
	}
	f.source = append(f.source, d.Source[at:]...)
	return f, true
}

// isBase64 reports whether s is non-empty and needs no escaping as base64 does
// not.
func isBase64(s string) bool {
	for i := range len(s) {
		switch c := s[i]; {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '+', c == '/', c == '=':
		default:
			return false
		}
	}
	return s != ""
}

// Filled returns the source with values[i] as the content of elements[i],
// leaving the document as it is. It reports false when an element is not empty
// with a start and an end tag, a value is not base64, or the result would pass
// a limit: the caller then has to insert the text and read the result.
func (d *Document) Filled(elements []*Node, values []string, l Limits) ([]byte, bool) {
	f, ok := d.plan(elements, values, l)
	return f.source, ok
}

// Fill is Filled that changes the document to what Parse would make of the
// result. Only for a document that nothing else has seen.
func (d *Document) Fill(elements []*Node, values []string, l Limits) bool {
	f, ok := d.plan(elements, values, l)
	if !ok {
		return false
	}
	// An offset moves by what was added at or before it.
	moved := func(offset int) int {
		i, found := slices.BinarySearch(f.pos, offset)
		if found {
			i++
		}
		if i == 0 {
			return offset
		}
		return offset + f.grown[i-1]
	}
	stack := []*Node{d.Root}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		n.Start, n.ContentEnd, n.End = moved(n.Start), moved(n.ContentEnd), moved(n.End)
		for _, c := range n.Children {
			if c.Kind == ElementNode {
				stack = append(stack, c)
			}
		}
	}
	for i, n := range elements {
		n.Children = []*Node{{Kind: TextNode, Parent: n, Data: values[i]}}
	}
	d.Source = f.source
	d.Nodes += len(elements)
	return true
}
