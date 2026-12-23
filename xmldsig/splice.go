package xmldsig

import (
	"cmp"
	"slices"

	"recursiveai.org/go/onecrypto/internal/xmltree"
)

// insertion is a fragment to add at the end of an element's content.
type insertion struct {
	node *xmltree.Node
	data []byte
}

// splice adds fragments to the octets of a document and reads the result. All
// other octets stay as they are. A fragment that is not balanced content, and
// so would end its element early or swallow the end tag, is refused. starts
// gives the new offset of an old one.
func (d *Document) splice(list []insertion) (out *Document, starts func(int) int, err error) {
	list = slices.Clone(list)
	slices.SortFunc(list, func(a, b insertion) int { return cmp.Compare(a.node.ContentEnd, b.node.ContentEnd) })
	src := d.tree.Source
	size := len(src)
	for _, in := range list {
		size += len(in.data) + len(in.node.Prefix) + len(in.node.Local) + 4
	}
	// More than the limit is refused below, before it is allocated.
	b := make([]byte, 0, min(int64(size), d.limits.MaxSize))
	at := 0
	// grown[i] is how much longer the document is after insertion i.
	grown := make([]int, len(list))
	want := make([]int, len(list))
	for i, in := range list {
		pos := in.node.ContentEnd
		b = append(b, src[at:pos]...)
		at = pos
		// "<a/>" becomes "<a>...</a>".
		if empty := src[pos] == '/' && pos+2 == in.node.End; empty {
			b = append(b, '>')
			b = append(b, in.data...)
			want[i] = len(b)
			b = append(b, "</"...)
			b = append(b, in.node.QName()...)
			b = append(b, '>')
			at = in.node.End
		} else {
			b = append(b, in.data...)
			want[i] = len(b)
		}
		grown[i] = len(b) - at
		if int64(len(b)) > d.limits.MaxSize {
			return nil, nil, limited("document size")
		}
	}
	b = append(b, src[at:]...)
	tree, err := xmltree.ParseOwned(b, d.limits.tree())
	if err != nil {
		return nil, nil, err
	}
	out = &Document{tree: tree, limits: d.limits}
	starts = func(old int) int {
		for i, in := range slices.Backward(list) {
			if in.node.ContentEnd < old {
				return old + grown[i]
			}
		}
		return old
	}
	// A declaration or byte order mark is never part of Source twice, so the
	// offsets hold.
	for i, in := range list {
		n := out.at(starts(in.node.Start))
		if n == nil || n.ContentEnd != want[i] {
			return nil, nil, formatError("the fragment is not well-formed content")
		}
	}
	return out, starts, nil
}

// at returns the element that starts at the offset of Source.
func (d *Document) at(start int) *xmltree.Node {
	n := d.tree.Root
	for n != nil {
		if n.Start == start {
			return n
		}
		var next *xmltree.Node
		for _, c := range n.Children {
			if c.Kind == xmltree.ElementNode && c.Start <= start && start < c.End {
				next = c
				break
			}
		}
		n = next
	}
	return nil
}

// Insert returns a new document with fragment, which is XML content, added at
// the end of the content of parent. No other octet changes, so signatures that
// do not cover parent stay valid: this is how unsigned properties are added to
// a signature. Elements of d are not elements of the result.
func (d *Document) Insert(parent Element, fragment []byte) (*Document, error) {
	if parent.doc != d || parent.node == nil {
		return nil, formatError("the parent is not an element of this document")
	}
	out, _, err := d.splice([]insertion{{parent.node, fragment}})
	return out, err
}
