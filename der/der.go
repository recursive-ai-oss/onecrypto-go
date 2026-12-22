// Package der reads and writes ASN.1 encodings (ITU-T X.690): DER, and the BER
// forms that real messages contain, such as indefinite lengths and
// constructed strings.
//
// [Parse] and [Options.Parse] read from a byte slice, [Reader] reads a stream
// without holding it in memory, [Builder] writes DER and [Writer] writes
// indefinite-length BER.
//
// Reading is bounded. Lengths are checked against the data before anything is
// sliced or allocated, nesting depth and element counts are limited by
// [Options], and no function recurses on the depth of its input. Every error
// matches onecrypto.ErrFormat or onecrypto.ErrLimit with errors.Is.
package der

import (
	"bytes"
	"math"
	"strconv"

	"recursiveai.org/go/onecrypto/internal/errs"
)

// Class is the class of a tag (X.690 8.1.2.2).
type Class uint8

// The four tag classes.
const (
	ClassUniversal Class = iota
	ClassApplication
	ClassContext
	ClassPrivate
)

// Universal tag numbers (X.680 8.4).
const (
	TagBoolean         uint32 = 1
	TagInteger         uint32 = 2
	TagBitString       uint32 = 3
	TagOctetString     uint32 = 4
	TagNull            uint32 = 5
	TagOID             uint32 = 6
	TagEnumerated      uint32 = 10
	TagUTF8String      uint32 = 12
	TagSequence        uint32 = 16
	TagSet             uint32 = 17
	TagNumericString   uint32 = 18
	TagPrintableString uint32 = 19
	TagT61String       uint32 = 20
	TagIA5String       uint32 = 22
	TagUTCTime         uint32 = 23
	TagGeneralizedTime uint32 = 24
	TagVisibleString   uint32 = 26
	TagUniversalString uint32 = 28
	TagBMPString       uint32 = 30
)

// Default limits, used when the corresponding field of [Options] is zero.
const (
	DefaultMaxDepth    = 64
	DefaultMaxElements = 1 << 20
)

// SyntaxError describes a malformed encoding. It matches onecrypto.ErrFormat.
type SyntaxError struct {
	// Message says what is wrong.
	Message string
}

func (e *SyntaxError) Error() string { return "der: " + e.Message }

// Is reports whether target is the format category.
func (e *SyntaxError) Is(target error) bool { return target == errs.ErrFormat }

// LimitError reports that a limit of [Options] was exceeded. It matches
// onecrypto.ErrLimit.
type LimitError struct {
	// Limit names the limit.
	Limit string
}

func (e *LimitError) Error() string { return "der: " + e.Limit + " limit exceeded" }

// Is reports whether target is the limit category.
func (e *LimitError) Is(target error) bool { return target == errs.ErrLimit }

func syntax(msg string) error { return &SyntaxError{Message: msg} }

var (
	errTruncated = &SyntaxError{Message: "truncated element"}
	errDepth     = &LimitError{Limit: "nesting depth"}
	errElements  = &LimitError{Limit: "element count"}
)

// ErrTrailingData is returned by [Options.Decode] when bytes follow the
// element. It matches onecrypto.ErrFormat.
var ErrTrailingData error = &SyntaxError{Message: "trailing data"}

// Options controls reading. The zero value reads BER with the default limits.
type Options struct {
	// DER requires the distinguished encoding (X.690 sections 10 and 11) of
	// the element and of everything inside it.
	DER bool
	// MaxDepth is the deepest nesting of constructed elements. Zero means
	// DefaultMaxDepth.
	MaxDepth int
	// MaxElements is the most elements one constructed element may hold, and
	// the most headers walked to find the end of an indefinite-length one.
	// Zero means DefaultMaxElements.
	MaxElements int
}

func (o Options) maxDepth() int {
	if o.MaxDepth <= 0 {
		return DefaultMaxDepth
	}
	return o.MaxDepth
}

func (o Options) maxElements() int {
	if o.MaxElements <= 0 {
		return DefaultMaxElements
	}
	return o.MaxElements
}

// Element is one decoded tag, length and value. Its slices alias the input, so
// the exact received octets stay available for hashing.
type Element struct {
	Class       Class
	Tag         uint32
	Constructed bool
	// Indefinite is true when the element used the BER indefinite length.
	Indefinite bool
	// Raw is the complete encoding, end-of-contents octets included.
	Raw []byte
	// Content is the value octets, end-of-contents octets excluded.
	Content []byte

	opts  Options
	depth int
}

// header is a decoded identifier and length.
type header struct {
	class       Class
	tag         uint32
	constructed bool
	indefinite  bool
	size        int   // octets of identifier and length
	length      int64 // value octets; meaningless when indefinite
	minimal     bool  // the length is in its shortest form
}

// parseHeader decodes identifier and length octets at the start of b. It
// returns errTruncated when b is too short to hold them.
func parseHeader(b []byte) (header, error) {
	var h header
	if len(b) < 2 {
		return h, errTruncated
	}
	id := b[0]
	h.class = Class(id >> 6)
	h.constructed = id&0x20 != 0
	h.tag = uint32(id & 0x1f)
	pos := 1
	if h.tag == 0x1f {
		h.tag = 0
		for {
			if pos >= len(b) {
				return h, errTruncated
			}
			c := b[pos]
			// X.690 8.1.2.4.2: the first subsequent octet is not 0x80.
			if pos == 1 && c == 0x80 {
				return h, syntax("tag number is not minimal")
			}
			pos++
			if h.tag > math.MaxUint32>>7 {
				return h, syntax("tag number too large")
			}
			h.tag = h.tag<<7 | uint32(c&0x7f)
			if c&0x80 == 0 {
				break
			}
		}
		if h.tag < 0x1f {
			return h, syntax("long form used for a small tag number")
		}
	}
	if pos >= len(b) {
		return h, errTruncated
	}
	l := b[pos]
	pos++
	h.minimal = true
	switch {
	case l < 0x80:
		h.length = int64(l)
	case l == 0x80:
		if !h.constructed {
			return h, syntax("indefinite length on a primitive element")
		}
		h.indefinite = true
	case l == 0xff:
		return h, syntax("reserved length octet")
	default:
		k := int(l & 0x7f)
		if k > len(b)-pos {
			return h, errTruncated
		}
		var n uint64
		for i := 0; i < k; i++ {
			if n > math.MaxInt64>>8 {
				return h, syntax("length too large")
			}
			n = n<<8 | uint64(b[pos+i])
		}
		h.minimal = b[pos] != 0 && n >= 0x80
		pos += k
		h.length = int64(n)
	}
	h.size = pos
	if h.class == ClassUniversal {
		switch h.tag {
		case 0:
			return h, syntax("unexpected end-of-contents")
		case TagSequence, TagSet:
			// X.690 8.9.1, 8.11.1.
			if !h.constructed {
				return h, syntax("SEQUENCE or SET is primitive")
			}
		case TagBoolean, TagInteger, TagNull, TagOID, TagEnumerated:
			if h.constructed {
				return h, syntax("this type must be primitive")
			}
		}
	}
	return h, nil
}

func isEOC(b []byte) bool { return len(b) >= 2 && b[0] == 0 && b[1] == 0 }

// Parse reads one BER element from the front of data with the default limits
// and returns it with the bytes that follow it.
func Parse(data []byte) (Element, []byte, error) { return Options{}.Parse(data) }

// Parse reads one element from the front of data and returns it with the bytes
// that follow it.
func (o Options) Parse(data []byte) (Element, []byte, error) {
	e, rest, err := o.parseAt(data, 0)
	if err != nil {
		return Element{}, nil, err
	}
	if o.DER {
		if err := checkDER(e); err != nil {
			return Element{}, nil, err
		}
	}
	return e, rest, nil
}

// Decode reads data that holds exactly one element.
func (o Options) Decode(data []byte) (Element, error) {
	e, rest, err := o.Parse(data)
	if err != nil {
		return Element{}, err
	}
	if len(rest) != 0 {
		return Element{}, ErrTrailingData
	}
	return e, nil
}

func (o Options) parseAt(b []byte, depth int) (Element, []byte, error) {
	var e Element
	h, err := parseHeader(b)
	if err != nil {
		return e, nil, err
	}
	e = Element{Class: h.class, Tag: h.tag, Constructed: h.constructed, Indefinite: h.indefinite, opts: o, depth: depth}
	if !h.indefinite {
		if h.length > int64(len(b)-h.size) {
			return Element{}, nil, errTruncated
		}
		end := h.size + int(h.length)
		e.Content = b[h.size:end:end]
		e.Raw = b[:end:end]
		return e, b[end:], nil
	}
	n, err := o.indefiniteEnd(b[h.size:], depth)
	if err != nil {
		return Element{}, nil, err
	}
	end := h.size + n
	e.Content = b[h.size : end-2 : end-2]
	e.Raw = b[:end:end]
	return e, b[end:], nil
}

// indefiniteEnd returns the number of octets of b that belong to an
// indefinite-length element whose content starts at b, end-of-contents
// included. It counts open indefinite elements instead of recursing.
func (o Options) indefiniteEnd(b []byte, depth int) (int, error) {
	pos, open, seen := 0, 1, 0
	for open > 0 {
		if isEOC(b[pos:]) {
			pos += 2
			open--
			continue
		}
		h, err := parseHeader(b[pos:])
		if err != nil {
			return 0, err
		}
		if seen++; seen > o.maxElements() {
			return 0, errElements
		}
		pos += h.size
		if h.indefinite {
			open++
			if open+depth > o.maxDepth() {
				return 0, errDepth
			}
			continue
		}
		if h.length > int64(len(b)-pos) {
			return 0, errTruncated
		}
		pos += int(h.length)
	}
	return pos, nil
}

// Is reports whether the element has the given class and tag.
func (e Element) Is(class Class, tag uint32) bool { return e.Class == class && e.Tag == tag }

// IsUniversal reports whether the element has the universal class and the tag.
func (e Element) IsUniversal(tag uint32) bool { return e.Is(ClassUniversal, tag) }

// IsContext reports whether the element has the context-specific class and the
// tag.
func (e Element) IsContext(tag uint32) bool { return e.Is(ClassContext, tag) }

// Children returns the elements inside a constructed element.
func (e Element) Children() ([]Element, error) {
	return e.ChildrenMax(math.MaxInt)
}

// ChildrenMax is [Element.Children] for a caller that allows at most max of
// them. It stops at the first one over, with a *LimitError whose Limit is
// "child count", so that a long list costs no more than a short one.
func (e Element) ChildrenMax(max int) ([]Element, error) {
	if !e.Constructed {
		return nil, syntax("element is not constructed")
	}
	if e.depth+1 >= e.opts.maxDepth() {
		if len(e.Content) == 0 {
			return nil, nil
		}
		return nil, errDepth
	}
	var out []Element
	for b := e.Content; len(b) > 0; {
		if len(out) >= e.opts.maxElements() {
			return nil, errElements
		}
		if len(out) >= max {
			return nil, &LimitError{Limit: "child count"}
		}
		c, rest, err := e.opts.parseAt(b, e.depth+1)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
		b = rest
	}
	return out, nil
}

// Explicit returns the single element inside an explicitly tagged element.
func (e Element) Explicit() (Element, error) {
	if !e.Constructed || len(e.Content) == 0 {
		return Element{}, syntax("explicit tag holds no element")
	}
	if e.depth+1 >= e.opts.maxDepth() {
		return Element{}, errDepth
	}
	c, rest, err := e.opts.parseAt(e.Content, e.depth+1)
	if err != nil {
		return Element{}, err
	}
	if len(rest) != 0 {
		return Element{}, syntax("explicit tag holds more than one element")
	}
	return c, nil
}

// checkDER walks e and everything inside it with an explicit stack and applies
// the distinguished encoding rules.
func checkDER(e Element) error {
	type level struct {
		rest []byte
		set  bool
		prev []byte
	}
	if err := checkDERElement(e); err != nil {
		return err
	}
	if !e.Constructed {
		return nil
	}
	stack := []level{{rest: e.Content, set: e.IsUniversal(TagSet)}}
	for len(stack) > 0 {
		top := &stack[len(stack)-1]
		if len(top.rest) == 0 {
			stack = stack[:len(stack)-1]
			continue
		}
		c, rest, err := e.opts.parseAt(top.rest, 0)
		if err != nil {
			return err
		}
		// X.690 11.6: the elements of a set-of appear in ascending order.
		if top.set && top.prev != nil && bytes.Compare(top.prev, c.Raw) > 0 {
			return syntax("set elements are not in order")
		}
		top.prev, top.rest = c.Raw, rest
		if err := checkDERElement(c); err != nil {
			return err
		}
		if c.Constructed {
			if len(stack)+e.depth >= e.opts.maxDepth() {
				return errDepth
			}
			stack = append(stack, level{rest: c.Content, set: c.IsUniversal(TagSet)})
		}
	}
	return nil
}

func checkDERElement(e Element) error {
	h, err := parseHeader(e.Raw)
	if err != nil {
		return err
	}
	if h.indefinite {
		return syntax("DER forbids the indefinite length")
	}
	if !h.minimal {
		return syntax("length is not minimal")
	}
	if e.Class != ClassUniversal {
		return nil
	}
	if e.Tag == TagSequence || e.Tag == TagSet {
		return nil
	}
	// X.690 10.2: strings use the primitive form; so do the scalar types.
	if e.Constructed && e.Tag != 8 && e.Tag != 11 {
		return syntax("DER forbids this constructed form")
	}
	switch e.Tag {
	case TagBoolean:
		_, err = e.Bool()
		if err == nil && e.Content[0] != 0 && e.Content[0] != 0xff {
			return syntax("BOOLEAN is neither 0x00 nor 0xff")
		}
	case TagInteger, TagEnumerated:
		_, err = e.integer()
	case TagBitString:
		var bs []byte
		var unused int
		bs, unused, err = e.BitString()
		if err == nil && unused > 0 && bs[len(bs)-1]&(1<<unused-1) != 0 {
			return syntax("unused bits are not zero")
		}
	case TagNull:
		err = e.Null()
	case TagOID:
		_, err = e.OID()
	case TagUTCTime, TagGeneralizedTime:
		_, err = e.time(true)
	}
	return err
}

// describe names an element for error messages.
func describe(e Element) string {
	names := [...]string{"universal", "application", "context", "private"}
	return names[e.Class&3] + " " + strconv.FormatUint(uint64(e.Tag), 10)
}
