// Package xmltree reads XML 1.0 with namespaces into a tree that keeps
// everything canonicalization needs, and writes canonical XML from it.
//
// The reader is deliberately narrow: no document type declarations, no entities
// beyond the five predefined ones, no relative namespace names, and no two
// elements with the same ID. Nothing in the package recurses on the depth of
// the input.
package xmltree

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"recursiveai.org/go/onecrypto/internal/errs"
)

// Namespace names fixed by Namespaces in XML 1.0 section 3.
const (
	XMLNamespace   = "http://www.w3.org/XML/1998/namespace"
	XMLNSNamespace = "http://www.w3.org/2000/xmlns/"
)

// Limits bounds what Parse accepts. Every field must be positive.
type Limits struct {
	MaxSize int64 // octets of input
	// MaxDepth is the deepest element nesting.
	MaxDepth int
	// MaxNodes counts elements, attributes, namespace declarations, text
	// runs, comments and processing instructions.
	MaxNodes int
	// MaxAttributes counts the attributes and namespace declarations of one
	// element.
	MaxAttributes int
	// MaxBindings is the most namespace declarations in scope at once.
	MaxBindings int
	// MaxURILength is the longest namespace name, which canonicalization can
	// compare and repeat many times.
	MaxURILength int
	// MaxNamespaces is the most namespace declarations of the document. Zero
	// means no bound of its own.
	MaxNamespaces int
	// MaxValue is the most characters of one attribute value, text run,
	// comment or processing instruction. Zero means no bound of its own.
	MaxValue int
	// AllowDuplicateIDs accepts two elements with one ID. Such an ID then maps
	// to a nil element, so that it names neither.
	AllowDuplicateIDs bool
}

// Kind says what a Node is.
type Kind uint8

// The node kinds.
const (
	ElementNode Kind = iota + 1
	TextNode
	CommentNode
	PINode
)

// NS is a namespace declaration. An empty Prefix is the default namespace, and
// an empty URI then removes it.
type NS struct{ Prefix, URI string }

// Attr is an attribute that is not a namespace declaration.
type Attr struct{ Prefix, Local, Space, Value string }

// Node is an element, a run of text, a comment or a processing instruction.
type Node struct {
	Kind     Kind
	Parent   *Node
	Children []*Node

	// Prefix, Local and Space name an element. Local is the target of a
	// processing instruction.
	Prefix, Local, Space string
	// Data is the string value of text, a comment or a processing
	// instruction.
	Data  string
	NS    []NS
	Attrs []Attr

	// Start and End delimit an element in Document.Source. ContentEnd is the
	// offset of its end tag, or of the "/>" of an empty-element tag.
	Start, ContentEnd, End int
}

// QName returns the name of an element as written.
func (n *Node) QName() string { return qname(n.Prefix, n.Local) }

func qname(prefix, local string) string {
	if prefix == "" {
		return local
	}
	return prefix + ":" + local
}

// Lookup returns the namespace name bound to prefix at the element.
func (n *Node) Lookup(prefix string) (string, bool) {
	if prefix == "xml" {
		return XMLNamespace, true
	}
	for ; n != nil; n = n.Parent {
		for _, d := range n.NS {
			if d.Prefix == prefix {
				return d.URI, d.URI != ""
			}
		}
	}
	return "", false
}

// Within reports whether n is apex or one of its descendants.
func (n *Node) Within(apex *Node) bool {
	for ; n != nil; n = n.Parent {
		if n == apex {
			return true
		}
	}
	return false
}

// Document is a parsed document.
type Document struct {
	// Source is the document in UTF-8. Input in another encoding is converted
	// and loses its XML declaration.
	Source []byte
	// Top holds the children of the document itself: the document element and
	// the comments and processing instructions around it.
	Top  []*Node
	Root *Node
	// IDs maps the values of Id, ID and xml:id attributes to their elements.
	IDs   map[string]*Node
	Nodes int
}

func malformed(format string, args ...any) error {
	return errs.New(errs.ErrFormat, "xmldsig: malformed XML: "+fmt.Sprintf(format, args...))
}

func limited(what string) error {
	return errs.New(errs.ErrLimit, "xmldsig: XML "+what+" limit exceeded")
}

// Parse reads a document. It copies data.
func Parse(data []byte, l Limits) (*Document, error) {
	return parseDocument(data, l, false)
}

// ParseOwned is Parse for data that the caller gives up: the document may keep
// it as Source instead of a copy.
func ParseOwned(data []byte, l Limits) (*Document, error) {
	return parseDocument(data, l, true)
}

func parseDocument(data []byte, l Limits, owned bool) (*Document, error) {
	if int64(len(data)) > l.MaxSize {
		return nil, limited("size")
	}
	src, transcoded, err := decode(data, owned)
	if err != nil {
		return nil, err
	}
	if int64(len(src))/2 > l.MaxSize {
		return nil, limited("size")
	}
	p := &parser{src: src, str: string(src), limits: l, doc: &Document{IDs: map[string]*Node{}}, scope: map[string][]string{}}
	if err := p.declaration(transcoded); err != nil {
		return nil, err
	}
	if err := p.checkChars(); err != nil {
		return nil, err
	}
	if err := p.parse(); err != nil {
		return nil, err
	}
	p.doc.Source = p.src
	return p.doc, nil
}

// decode converts the input to UTF-8 where the first octets say it is UTF-16.
// transcoded is true when offsets no longer match the input.
func decode(data []byte, owned bool) (src []byte, transcoded bool, err error) {
	var order binary.ByteOrder
	switch {
	case len(data) >= 2 && data[0] == 0xFE && data[1] == 0xFF:
		order = binary.BigEndian
	case len(data) >= 2 && data[0] == 0xFF && data[1] == 0xFE:
		order = binary.LittleEndian
	default:
		data = bytes.TrimPrefix(data, []byte("\xEF\xBB\xBF"))
		if !owned {
			data = bytes.Clone(data)
		}
		return data, false, nil
	}
	data = data[2:]
	if len(data)%2 != 0 {
		return nil, false, malformed("odd number of octets in UTF-16")
	}
	units := make([]uint16, len(data)/2)
	for i := range units {
		units[i] = order.Uint16(data[2*i:])
	}
	src = make([]byte, 0, len(units))
	for i := 0; i < len(units); i++ {
		r := rune(units[i])
		if utf16.IsSurrogate(r) {
			if i+1 == len(units) {
				return nil, false, malformed("unpaired surrogate")
			}
			r = utf16.DecodeRune(r, rune(units[i+1]))
			if r == utf8.RuneError {
				return nil, false, malformed("unpaired surrogate")
			}
			i++
		}
		src = utf8.AppendRune(src, r)
	}
	return src, true, nil
}

type parser struct {
	src []byte
	// str is src as a string. Names and values that need no rewriting are
	// substrings of it, so that reading them allocates nothing.
	str    string
	pos    int
	limits Limits
	doc    *Document
	// open holds the elements not yet closed, outermost first.
	open     []*Node
	scope    map[string][]string
	bindings int
	declared int

	// nodes and pointers are blocks that nodes and child lists are cut from, to
	// allocate once for many. kids holds the children of the open elements,
	// those of open[i] from marks[i] on.
	nodes           []Node
	pointers        []*Node
	pointerSize     int
	kids            []*Node
	marks           []int
	attributes      []Attr
	freeAttr        []Attr
	block, attrSize int
}

// maxBlock is the most nodes, pointers or attributes allocated together.
const maxBlock = 256

// newNode returns a zero node from the current block.
func (p *parser) newNode() *Node {
	if len(p.nodes) == 0 {
		p.block = min(max(2*p.block, 8), maxBlock)
		p.nodes = make([]Node, p.block)
	}
	n := &p.nodes[0]
	p.nodes = p.nodes[1:]
	return n
}

// cut returns a copy of list, of its own length and capacity, taken from a
// block where it is small.
func cut[T any](block *[]T, size *int, list []T) []T {
	n := len(list)
	if n > maxBlock/4 {
		return slices.Clone(list)
	}
	if n > len(*block) {
		*size = min(max(2**size, 8, n), maxBlock)
		*block = make([]T, *size)
	}
	out := (*block)[:n:n]
	*block = (*block)[n:]
	copy(out, list)
	return out
}

func (p *parser) has(s string) bool {
	return len(p.src)-p.pos >= len(s) && string(p.src[p.pos:p.pos+len(s)]) == s
}

func (p *parser) eat(s string) bool {
	if !p.has(s) {
		return false
	}
	p.pos += len(s)
	return true
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

// space skips white space and reports whether there was any.
func (p *parser) space() bool {
	start := p.pos
	for p.pos < len(p.src) && isSpace(p.src[p.pos]) {
		p.pos++
	}
	return p.pos > start
}

// until returns the octets up to the delimiter and skips both.
func (p *parser) until(delim, what string) (string, error) {
	i := strings.Index(p.str[p.pos:], delim)
	if i < 0 {
		return "", malformed("unterminated %s", what)
	}
	s := p.str[p.pos : p.pos+i]
	p.pos += i + len(delim)
	return s, nil
}

// declaration reads the XML declaration (XML 1.0 section 2.8) and converts
// single-octet encodings.
func (p *parser) declaration(transcoded bool) error {
	encoding := ""
	declared := len(p.src) > 5 && string(p.src[:5]) == "<?xml" && isSpace(p.src[5])
	if declared {
		p.pos = 5
		last := 0
		for {
			space := p.space()
			if p.eat("?>") {
				break
			}
			name, err := p.name()
			if err != nil || !space {
				return malformed("XML declaration")
			}
			p.space()
			if !p.eat("=") {
				return malformed("XML declaration")
			}
			p.space()
			if p.pos >= len(p.src) || p.src[p.pos] != '"' && p.src[p.pos] != '\'' {
				return malformed("XML declaration")
			}
			p.pos++
			value, err := p.until(p.str[p.pos-1:p.pos], "XML declaration")
			if err != nil {
				return err
			}
			order := map[string]int{"version": 1, "encoding": 2, "standalone": 3}[name]
			if order <= last || last == 0 && order != 1 {
				return malformed("XML declaration")
			}
			last = order
			switch {
			case order == 1 && value != "1.0":
				return errs.New(errs.ErrUnsupported, "xmldsig: only XML 1.0 is supported")
			case order == 2:
				encoding = strings.ToUpper(value)
			case order == 3 && value != "yes" && value != "no":
				return malformed("XML declaration")
			}
		}
		if last == 0 {
			return malformed("XML declaration")
		}
	}
	latin := false
	switch {
	case transcoded:
		if encoding != "" && encoding != "UTF-16" && encoding != "UTF-16LE" && encoding != "UTF-16BE" {
			return malformed("the declared encoding is not the one used")
		}
	case encoding == "" || encoding == "UTF-8" || encoding == "US-ASCII":
		if encoding == "US-ASCII" {
			for _, c := range p.src {
				if c >= 0x80 {
					return malformed("not US-ASCII")
				}
			}
		}
		return nil
	case encoding == "ISO-8859-1":
		latin = true
	default:
		return errs.New(errs.ErrUnsupported, "xmldsig: character encoding not supported")
	}
	// The result is UTF-8, which the declaration would contradict.
	rest, text := p.src[p.pos:], p.str[p.pos:]
	if latin {
		out := make([]byte, 0, len(rest))
		for _, c := range rest {
			out = utf8.AppendRune(out, rune(c))
		}
		rest, text = out, string(out)
	}
	p.src, p.str, p.pos = rest, text, 0
	return nil
}

// checkChars applies the Char production (XML 1.0 section 2.2) once to the
// whole input, so that nothing else needs to.
func (p *parser) checkChars() error {
	for i := p.pos; i < len(p.src); {
		c := p.src[i]
		if c < utf8.RuneSelf {
			if c < 0x20 && c != '\t' && c != '\n' && c != '\r' {
				return malformed("forbidden control character")
			}
			i++
			continue
		}
		r, n := utf8.DecodeRune(p.src[i:])
		if r == utf8.RuneError && n == 1 {
			return malformed("invalid UTF-8")
		}
		if r == 0xFFFE || r == 0xFFFF {
			return malformed("forbidden character")
		}
		i += n
	}
	return nil
}

func isNameStart(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r == '_', r == ':':
		return true
	case r < 0xC0:
		return false
	}
	return r <= 0xD6 || r >= 0xD8 && r <= 0xF6 || r >= 0xF8 && r <= 0x2FF ||
		r >= 0x370 && r <= 0x37D || r >= 0x37F && r <= 0x1FFF || r >= 0x200C && r <= 0x200D ||
		r >= 0x2070 && r <= 0x218F || r >= 0x2C00 && r <= 0x2FEF || r >= 0x3001 && r <= 0xD7FF ||
		r >= 0xF900 && r <= 0xFDCF || r >= 0xFDF0 && r <= 0xFFFD || r >= 0x10000 && r <= 0xEFFFF
}

func isNameChar(r rune) bool {
	return isNameStart(r) || r >= '0' && r <= '9' || r == '-' || r == '.' || r == 0xB7 ||
		r >= 0x300 && r <= 0x36F || r >= 0x203F && r <= 0x2040
}

// name reads a Name (XML 1.0 section 2.3).
func (p *parser) name() (string, error) {
	start := p.pos
	for p.pos < len(p.src) {
		r, n := rune(p.src[p.pos]), 1
		if r >= utf8.RuneSelf {
			r, n = utf8.DecodeRune(p.src[p.pos:])
		}
		if p.pos == start && !isNameStart(r) || !isNameChar(r) {
			break
		}
		p.pos += n
	}
	if p.pos == start {
		return "", malformed("a name was expected")
	}
	return p.str[start:p.pos], nil
}

// qualified reads a QName (Namespaces in XML 1.0 section 4).
func (p *parser) qualified() (prefix, local string, err error) {
	s, err := p.name()
	if err != nil {
		return "", "", err
	}
	prefix, local, found := strings.Cut(s, ":")
	if !found {
		return "", s, nil
	}
	r, _ := utf8.DecodeRuneInString(local)
	if prefix == "" || local == "" || strings.Contains(local, ":") || !isNameStart(r) {
		return "", "", malformed("not a qualified name")
	}
	return prefix, local, nil
}

// node adds a copy of v to the tree and returns it.
func (p *parser) node(v Node) error {
	if err := p.count(1); err != nil {
		return err
	}
	if err := p.value(v.Data); err != nil {
		return err
	}
	n := p.newNode()
	*n = v
	p.add(n)
	return nil
}

// add puts a node into the tree.
func (p *parser) add(n *Node) {
	if len(p.open) == 0 {
		p.doc.Top = append(p.doc.Top, n)
		return
	}
	n.Parent = p.open[len(p.open)-1]
	p.kids = append(p.kids, n)
}

func (p *parser) value(v string) error {
	if m := p.limits.MaxValue; m > 0 && len(v) > m && utf8.RuneCountInString(v) > m {
		return limited("value length")
	}
	return nil
}

func (p *parser) count(n int) error {
	p.doc.Nodes += n
	if p.doc.Nodes > p.limits.MaxNodes {
		return limited("node count")
	}
	return nil
}

func (p *parser) parse() error {
	for p.pos < len(p.src) {
		var err error
		switch {
		case p.src[p.pos] != '<':
			err = p.text()
		case p.eat("<!--"):
			err = p.comment()
		case p.eat("<![CDATA["):
			err = p.cdata()
		case p.has("<!"):
			return malformed("document type declarations are not accepted")
		case p.eat("<?"):
			err = p.instruction()
		case p.has("</"):
			err = p.endTag()
		default:
			err = p.startTag()
		}
		if err != nil {
			return err
		}
	}
	if len(p.open) != 0 {
		return malformed("unclosed element")
	}
	if p.doc.Root == nil {
		return malformed("no document element")
	}
	return nil
}

func (p *parser) text() error {
	end := bytes.IndexByte(p.src[p.pos:], '<')
	if end < 0 {
		end = len(p.src) - p.pos
	}
	raw := p.str[p.pos : p.pos+end]
	p.pos += end
	if len(p.open) == 0 {
		for i := range len(raw) {
			if !isSpace(raw[i]) {
				return malformed("text outside the document element")
			}
		}
		return nil
	}
	if strings.Contains(raw, "]]>") {
		return malformed(`"]]>" in character data`)
	}
	s, err := unescape(raw, false)
	if err != nil {
		return err
	}
	return p.node(Node{Kind: TextNode, Data: s})
}

// lineEnds applies XML 1.0 section 2.11.
func lineEnds(s string) string {
	if strings.IndexByte(s, '\r') < 0 {
		return s
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\r", "\n")
}

// unescape resolves references and normalizes line ends, and for an attribute
// value white space (XML 1.0 sections 2.11, 3.3.3 and 4.1).
func unescape(raw string, attribute bool) (string, error) {
	// strings.IndexByte is far quicker than a search for any of several.
	if strings.IndexByte(raw, '&') < 0 && strings.IndexByte(raw, '\r') < 0 &&
		(!attribute || strings.IndexByte(raw, '\n') < 0 && strings.IndexByte(raw, '\t') < 0 && strings.IndexByte(raw, '<') < 0) {
		return raw, nil
	}
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		switch c := raw[i]; {
		case c == '\r':
			if i+1 < len(raw) && raw[i+1] == '\n' {
				i++
			}
			if attribute {
				b.WriteByte(' ')
			} else {
				b.WriteByte('\n')
			}
		case attribute && (c == '\n' || c == '\t'):
			b.WriteByte(' ')
		case attribute && c == '<':
			return "", malformed(`"<" in an attribute value`)
		case c == '&':
			// The longest reference worth reading is "&#x10FFFF;" with a few
			// leading zeros.
			end := strings.IndexByte(raw[i:min(len(raw), i+32)], ';')
			if end < 0 {
				return "", malformed("unterminated reference")
			}
			r, err := reference(raw[i+1 : i+end])
			if err != nil {
				return "", err
			}
			b.WriteRune(r)
			i += end
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), nil
}

func reference(s string) (rune, error) {
	switch s {
	case "amp":
		return '&', nil
	case "lt":
		return '<', nil
	case "gt":
		return '>', nil
	case "apos":
		return '\'', nil
	case "quot":
		return '"', nil
	}
	digits, ok := strings.CutPrefix(s, "#")
	if !ok {
		return 0, malformed("undeclared entity")
	}
	base := rune(10)
	if d, hex := strings.CutPrefix(digits, "x"); hex {
		digits, base = d, 16
	}
	var r rune
	for _, c := range digits {
		var v rune
		switch {
		case c >= '0' && c <= '9':
			v = c - '0'
		case base == 16 && c >= 'a' && c <= 'f':
			v = c - 'a' + 10
		case base == 16 && c >= 'A' && c <= 'F':
			v = c - 'A' + 10
		default:
			return 0, malformed("character reference")
		}
		if r = r*base + v; r > utf8.MaxRune {
			return 0, malformed("character reference")
		}
	}
	valid := r == '\t' || r == '\n' || r == '\r' || r >= 0x20 && utf8.ValidRune(r) && r != 0xFFFE && r != 0xFFFF
	if digits == "" || !valid {
		return 0, malformed("character reference")
	}
	return r, nil
}

func (p *parser) comment() error {
	data, err := p.until("--", "comment")
	if err != nil {
		return err
	}
	if !p.eat(">") {
		return malformed(`"--" in a comment`)
	}
	return p.node(Node{Kind: CommentNode, Data: lineEnds(data)})
}

func (p *parser) cdata() error {
	if len(p.open) == 0 {
		return malformed("CDATA outside the document element")
	}
	data, err := p.until("]]>", "CDATA section")
	if err != nil || len(data) == 0 {
		return err
	}
	return p.node(Node{Kind: TextNode, Data: lineEnds(data)})
}

func (p *parser) instruction() error {
	target, err := p.name()
	if err != nil {
		return err
	}
	// XML 1.0 section 2.6 and Namespaces section 7.
	if strings.EqualFold(target, "xml") || strings.Contains(target, ":") {
		return malformed("processing instruction target")
	}
	space := p.space()
	data, err := p.until("?>", "processing instruction")
	if err != nil {
		return err
	}
	if !space && len(data) != 0 {
		return malformed("processing instruction")
	}
	return p.node(Node{Kind: PINode, Local: target, Data: lineEnds(data)})
}

func (p *parser) startTag() error {
	start := p.pos
	p.pos++
	prefix, local, err := p.qualified()
	if err != nil {
		return err
	}
	if len(p.open) == 0 && p.doc.Root != nil {
		return malformed("more than one document element")
	}
	if len(p.open) >= p.limits.MaxDepth {
		return limited("depth")
	}
	v := Node{Kind: ElementNode, Prefix: prefix, Local: local, Start: start}
	p.attributes = p.attributes[:0]
	empty := false
	for count := 0; ; count++ {
		space := p.space()
		if p.eat(">") {
			break
		}
		if p.has("/>") {
			empty = true
			v.ContentEnd = p.pos
			p.pos += 2
			break
		}
		if !space {
			return malformed("start tag")
		}
		if count >= p.limits.MaxAttributes {
			return limited("attribute count")
		}
		if err := p.attribute(&v); err != nil {
			return err
		}
	}
	if len(p.attributes) > 0 {
		v.Attrs = cut(&p.freeAttr, &p.attrSize, p.attributes)
	}
	n := p.newNode()
	*n = v
	if err := p.resolve(n); err != nil {
		return err
	}
	if err := p.count(1); err != nil {
		return err
	}
	p.add(n)
	if len(p.open) == 0 {
		p.doc.Root = n
	}
	p.open = append(p.open, n)
	p.marks = append(p.marks, len(p.kids))
	if empty {
		n.End = p.pos
		p.close()
	}
	return nil
}

func (p *parser) attribute(n *Node) error {
	prefix, local, err := p.qualified()
	if err != nil {
		return err
	}
	p.space()
	if !p.eat("=") {
		return malformed("attribute")
	}
	p.space()
	if p.pos >= len(p.src) || p.src[p.pos] != '"' && p.src[p.pos] != '\'' {
		return malformed("attribute value is not quoted")
	}
	p.pos++
	raw, err := p.until(p.str[p.pos-1:p.pos], "attribute value")
	if err != nil {
		return err
	}
	value, err := unescape(raw, true)
	if err != nil {
		return err
	}
	if err := p.count(1); err != nil {
		return err
	}
	if err := p.value(value); err != nil {
		return err
	}
	switch {
	case prefix == "" && local == "xmlns":
		return p.declare(n, "", value)
	case prefix == "xmlns":
		return p.declare(n, local, value)
	}
	p.attributes = append(p.attributes, Attr{Prefix: prefix, Local: local, Value: value})
	return nil
}

// absolute reports whether s begins with a URI scheme (RFC 3986 section 3.1).
func absolute(s string) bool {
	scheme, _, found := strings.Cut(s, ":")
	return found && isScheme(scheme)
}

// declare applies the constraints of Namespaces in XML 1.0 sections 3 and 5,
// and refuses relative names as Canonical XML 1.0 section 2.1 requires.
func (p *parser) declare(n *Node, prefix, uri string) error {
	for _, d := range n.NS {
		if d.Prefix == prefix {
			return malformed("namespace declared twice")
		}
	}
	if prefix == "xml" {
		if uri != XMLNamespace {
			return malformed("the xml prefix is rebound")
		}
		return nil
	}
	switch {
	case prefix == "xmlns" || uri == XMLNamespace || uri == XMLNSNamespace:
		return malformed("reserved namespace")
	case uri == "" && prefix != "":
		return malformed("a prefix cannot be undeclared")
	case len(uri) > p.limits.MaxURILength:
		return limited("namespace name length")
	case uri != "" && !absolute(uri):
		return malformed("relative namespace name")
	}
	if p.declared++; p.limits.MaxNamespaces > 0 && p.declared > p.limits.MaxNamespaces {
		return limited("namespace declaration")
	}
	if p.bindings >= p.limits.MaxBindings {
		return limited("namespace declaration")
	}
	p.bindings++
	n.NS = append(n.NS, NS{prefix, uri})
	p.scope[prefix] = append(p.scope[prefix], uri)
	return nil
}

func (p *parser) lookup(prefix string) string {
	if prefix == "xml" {
		return XMLNamespace
	}
	s := p.scope[prefix]
	if len(s) == 0 {
		return ""
	}
	return s[len(s)-1]
}

// resolve gives the element and its attributes their namespaces and records
// the element's IDs.
func (p *parser) resolve(n *Node) error {
	n.Space = p.lookup(n.Prefix)
	if n.Prefix != "" && n.Space == "" {
		return malformed("undeclared prefix")
	}
	const few = 8
	var seen map[[2]string]bool
	if len(n.Attrs) > few {
		seen = make(map[[2]string]bool, len(n.Attrs))
	}
	for i := range n.Attrs {
		a := &n.Attrs[i]
		if a.Prefix != "" {
			if a.Space = p.lookup(a.Prefix); a.Space == "" {
				return malformed("undeclared prefix")
			}
		}
		if seen == nil {
			for _, b := range n.Attrs[:i] {
				if b.Local == a.Local && b.Space == a.Space {
					return malformed("attribute appears twice")
				}
			}
		} else {
			key := [2]string{a.Space, a.Local}
			if seen[key] {
				return malformed("attribute appears twice")
			}
			seen[key] = true
		}
		if IsID(a) {
			id := IDValue(a)
			other, ok := p.doc.IDs[id]
			switch {
			case !ok:
				p.doc.IDs[id] = n
			case other == n:
			case p.limits.AllowDuplicateIDs:
				p.doc.IDs[id] = nil
			default:
				return malformed("two elements have the same ID")
			}
		}
	}
	return nil
}

// IsID reports whether an attribute identifies its element. Without a document
// type or schema these are the names taken to do so.
func IsID(a *Attr) bool {
	return a.Space == "" && (a.Local == "Id" || a.Local == "ID") || a.Space == XMLNamespace && a.Local == "id"
}

// IDValue returns the ID an identifying attribute gives. xml:id 1.0 section 4:
// the value of xml:id is normalized as that of an ID, without the spaces
// around it and with one space for each run of them. The attribute itself,
// and so the canonical form, keeps the value as read.
func IDValue(a *Attr) string {
	if a.Space != XMLNamespace {
		return a.Value
	}
	return strings.Join(strings.FieldsFunc(a.Value, func(r rune) bool { return r == ' ' }), " ")
}

func (p *parser) endTag() error {
	contentEnd := p.pos
	p.pos += 2
	prefix, local, err := p.qualified()
	if err != nil {
		return err
	}
	p.space()
	if !p.eat(">") || len(p.open) == 0 {
		return malformed("end tag")
	}
	n := p.open[len(p.open)-1]
	if n.Prefix != prefix || n.Local != local {
		return malformed("end tag does not match")
	}
	n.ContentEnd, n.End = contentEnd, p.pos
	p.close()
	return nil
}

func (p *parser) close() {
	n := p.open[len(p.open)-1]
	for _, d := range n.NS {
		p.scope[d.Prefix] = p.scope[d.Prefix][:len(p.scope[d.Prefix])-1]
	}
	p.bindings -= len(n.NS)
	mark := p.marks[len(p.marks)-1]
	if len(p.kids) > mark {
		n.Children = cut(&p.pointers, &p.pointerSize, p.kids[mark:])
	}
	p.kids, p.marks = p.kids[:mark], p.marks[:len(p.marks)-1]
	p.open = p.open[:len(p.open)-1]
}
