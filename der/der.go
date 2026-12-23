// Package der reads and writes ASN.1 encodings (ITU-T X.690): DER, and the BER
// forms that real messages contain, such as indefinite lengths and
// constructed strings.
//
// [Parse] and [Options.Parse] read from a byte slice, [Reader] reads a stream
// without holding it in memory, [Builder] writes DER and [Writer] writes
// indefinite-length BER.
//
// [Options.FromBER] rewrites BER as DER, and [DecodePEM] reads the textual
// encoding of RFC 7468.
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
	TagGeneralString   uint32 = 27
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

// Reason says what kind of fault a [SyntaxError] found.
type Reason string

// The reasons.
const (
	ReasonTruncated     Reason = "truncated"      // the data ends inside an element
	ReasonTag           Reason = "tag"            // malformed identifier octets
	ReasonLength        Reason = "length"         // malformed or forbidden length octets
	ReasonNotCanonical  Reason = "not-canonical"  // valid BER that DER or CER forbids
	ReasonConstructed   Reason = "constructed"    // wrong primitive or constructed form
	ReasonContent       Reason = "content"        // value octets that do not suit the type
	ReasonRange         Reason = "range"          // a number too large for what reads it
	ReasonUnexpectedTag Reason = "unexpected-tag" // another type than the one asked for
	ReasonTrailing      Reason = "trailing"       // octets after the element
)

// SyntaxError describes a malformed encoding. It matches onecrypto.ErrFormat.
type SyntaxError struct {
	// Reason classifies the fault.
	Reason Reason
	// Offset is the position of the refused element in the input of
	// [Options.Parse], [Options.Decode] or a [Reader]. It is 0 for errors of
	// the value accessors of an [Element].
	Offset int64
	// Message says what is wrong.
	Message string
}

func (e *SyntaxError) Error() string { return "der: " + e.Message }

// Is reports whether target is the format category, or [ErrTrailingData] for
// an error with that reason.
func (e *SyntaxError) Is(target error) bool {
	return target == errs.ErrFormat || e.Reason == ReasonTrailing && target == ErrTrailingData
}

// The limits a [LimitError] names.
const (
	LimitDepth         = "nesting depth"
	LimitElements      = "element count"
	LimitSize          = "input size"
	LimitCopied        = "joined value size"
	LimitStringNesting = "string nesting"
	LimitElementSize   = "element size"
	LimitInteger       = "INTEGER size"
)

// LimitError reports that a limit of [Options] was exceeded. It matches
// onecrypto.ErrLimit.
type LimitError struct {
	// Limit names the limit, one of the Limit constants.
	Limit string
	// Offset is as in [SyntaxError].
	Offset int64
}

func (e *LimitError) Error() string { return "der: " + e.Limit + " limit exceeded" }

// Is reports whether target is the limit category.
func (e *LimitError) Is(target error) bool { return target == errs.ErrLimit }

func fault(reason Reason, msg string) error { return &SyntaxError{Reason: reason, Message: msg} }

// syntax reports value octets or structure that do not suit what is read.
func syntax(msg string) error { return fault(ReasonContent, msg) }

// locate returns a copy of err with its offset moved on by n.
func locate(err error, n int) error {
	switch e := err.(type) {
	case *SyntaxError:
		c := *e
		c.Offset += int64(n)
		return &c
	case *LimitError:
		c := *e
		c.Offset += int64(n)
		return &c
	}
	return err
}

var (
	errTruncated = &SyntaxError{Reason: ReasonTruncated, Message: "truncated element"}
	errDepth     = &LimitError{Limit: LimitDepth}
	errElements  = &LimitError{Limit: LimitElements}
)

// ErrTrailingData is matched by the error [Options.Decode] returns when bytes
// follow the element. It matches onecrypto.ErrFormat.
var ErrTrailingData error = &SyntaxError{Reason: ReasonTrailing, Message: "trailing data"}

// Options controls reading. The zero value reads BER with the default limits.
type Options struct {
	// DER requires the distinguished encoding (X.690 sections 10 and 11) of
	// the element and of everything inside it.
	DER bool
	// CER requires the canonical encoding (X.690 sections 9 and 11): the
	// indefinite length for constructed values and strings cut into segments
	// of 1000 octets. It is ignored when DER is set. Like DER, it cannot judge
	// implicitly tagged strings, whose type the encoding does not say.
	CER bool
	// MaxDepth is the deepest nesting of constructed elements. Zero means
	// DefaultMaxDepth.
	MaxDepth int
	// MaxElements is the most elements one constructed element may hold, and
	// the most headers walked to find the end of an indefinite-length one.
	// Zero means DefaultMaxElements.
	MaxElements int
	// MaxSize is the largest input: of the slice given to Parse or Decode, or
	// of everything a Reader consumes. Zero means no bound, since a slice is
	// already in memory and a Reader holds little of its stream.
	MaxSize int
	// MaxCopied is the largest value an accessor joins from the segments of a
	// constructed string. Zero means no bound beyond the input, which the
	// joined value is always smaller than.
	MaxCopied int
	// MaxStringNesting is the most levels of constructed encoding one string
	// may use, the outermost included. Zero means MaxDepth alone applies.
	MaxStringNesting int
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
				return h, fault(ReasonTag, "tag number is not minimal")
			}
			pos++
			if h.tag > math.MaxUint32>>7 {
				return h, fault(ReasonTag, "tag number too large")
			}
			h.tag = h.tag<<7 | uint32(c&0x7f)
			if c&0x80 == 0 {
				break
			}
		}
		if h.tag < 0x1f {
			return h, fault(ReasonTag, "long form used for a small tag number")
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
			return h, fault(ReasonLength, "indefinite length on a primitive element")
		}
		h.indefinite = true
	case l == 0xff:
		return h, fault(ReasonLength, "reserved length octet")
	default:
		k := int(l & 0x7f)
		if k > len(b)-pos {
			return h, errTruncated
		}
		var n uint64
		for i := 0; i < k; i++ {
			if n > math.MaxInt64>>8 {
				return h, fault(ReasonLength, "length too large")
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
			return h, fault(ReasonTag, "unexpected end-of-contents")
		case TagSequence, TagSet:
			// X.690 8.9.1, 8.11.1.
			if !h.constructed {
				return h, fault(ReasonConstructed, "SEQUENCE or SET is primitive")
			}
		case TagBoolean, TagInteger, TagNull, TagOID, TagEnumerated:
			if h.constructed {
				return h, fault(ReasonConstructed, "this type must be primitive")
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
	if o.MaxSize > 0 && len(data) > o.MaxSize {
		return Element{}, nil, &LimitError{Limit: LimitSize}
	}
	e, rest, err := o.parseAt(data, 0)
	if err != nil {
		return Element{}, nil, err
	}
	if o.DER || o.CER {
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
		return Element{}, locate(ErrTrailingData, len(data)-len(rest))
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
		return Element{}, nil, locate(err, h.size)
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
			return 0, locate(err, pos)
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
		return Element{}, fault(ReasonContent, "explicit tag holds no element")
	}
	if e.depth+1 >= e.opts.maxDepth() {
		return Element{}, errDepth
	}
	c, rest, err := e.opts.parseAt(e.Content, e.depth+1)
	if err != nil {
		return Element{}, err
	}
	if len(rest) != 0 {
		return Element{}, fault(ReasonContent, "explicit tag holds more than one element")
	}
	return c, nil
}

// headerSize is the number of identifier and length octets of e.
func (e Element) headerSize() int {
	n := len(e.Raw) - len(e.Content)
	if e.Indefinite {
		n -= 2
	}
	return n
}

// checkDER walks e and everything inside it with an explicit stack and applies
// the distinguished or canonical encoding rules.
func checkDER(e Element) error {
	type level struct {
		rest []byte
		end  int // offset of the end of the content
		set  bool
		prev []byte
	}
	if err := checkElement(e); err != nil {
		return err
	}
	if !e.Constructed {
		return nil
	}
	stack := []level{{rest: e.Content, end: e.headerSize() + len(e.Content), set: e.IsUniversal(TagSet)}}
	for len(stack) > 0 {
		top := &stack[len(stack)-1]
		if len(top.rest) == 0 {
			stack = stack[:len(stack)-1]
			continue
		}
		off := top.end - len(top.rest)
		c, rest, err := e.opts.parseAt(top.rest, 0)
		if err != nil {
			return locate(err, off)
		}
		// X.690 11.6: the elements of a set-of appear in ascending order.
		if top.set && top.prev != nil && bytes.Compare(top.prev, c.Raw) > 0 {
			return locate(fault(ReasonNotCanonical, "set elements are not in order"), off)
		}
		top.prev, top.rest = c.Raw, rest
		if err := checkElement(c); err != nil {
			return locate(err, off)
		}
		if c.Constructed {
			if len(stack)+e.depth >= e.opts.maxDepth() {
				return locate(errDepth, off)
			}
			stack = append(stack, level{rest: c.Content, end: off + c.headerSize() + len(c.Content), set: c.IsUniversal(TagSet)})
		}
	}
	return nil
}

// cerSegment is the size of a segment of a constructed string (X.690 9.2).
const cerSegment = 1000

// mayBeConstructed reports the universal types besides SEQUENCE and SET that
// are constructed by nature: EXTERNAL and EMBEDDED PDV.
func mayBeConstructed(tag uint32) bool { return tag == 8 || tag == 11 }

// isString reports whether the universal type has a constructed form that the
// distinguished encoding forbids and the canonical one cuts into segments.
func isString(tag uint32) bool {
	switch tag {
	case TagBitString, TagOctetString, 7, TagUTF8String, TagNumericString, TagPrintableString, TagT61String, 21,
		TagIA5String, TagUTCTime, TagGeneralizedTime, 25, TagVisibleString, TagGeneralString, TagUniversalString, TagBMPString:
		return true
	}
	return false
}

// checkElement applies the rules of DER or CER to one element, leaving what is
// inside it to the caller.
func checkElement(e Element) error {
	h, err := parseHeader(e.Raw)
	if err != nil {
		return err
	}
	cer := !e.opts.DER
	switch {
	case h.indefinite && !cer:
		return fault(ReasonLength, "DER forbids the indefinite length")
	case cer && e.Constructed && !h.indefinite:
		// X.690 9.1.
		return fault(ReasonLength, "CER requires the indefinite length for constructed elements")
	case !h.indefinite && !h.minimal:
		return fault(ReasonNotCanonical, "length is not minimal")
	}
	if e.Class != ClassUniversal || e.Tag == TagSequence || e.Tag == TagSet {
		return nil
	}
	switch {
	case e.Constructed && mayBeConstructed(e.Tag):
	case e.Constructed && cer && isString(e.Tag):
		return checkSegments(e)
	case e.Constructed:
		// X.690 10.2.
		return fault(ReasonConstructed, "this type must be primitive under these rules")
	case cer && isString(e.Tag) && len(e.Content) > cerSegment:
		return fault(ReasonConstructed, "CER requires a string this long to be constructed")
	}
	switch e.Tag {
	case TagBoolean:
		_, err = e.Bool()
		if err == nil && e.Content[0] != 0 && e.Content[0] != 0xff {
			return fault(ReasonNotCanonical, "BOOLEAN is neither 0x00 nor 0xff")
		}
	case TagInteger, TagEnumerated:
		_, err = e.integer()
	case TagBitString:
		var bs []byte
		var unused int
		bs, unused, err = e.BitString()
		if err == nil && unused > 0 && bs[len(bs)-1]&(1<<unused-1) != 0 {
			return fault(ReasonNotCanonical, "unused bits are not zero")
		}
	case TagNull:
		err = e.Null()
	case TagOID:
		err = e.checkOID()
	case TagUTCTime, TagGeneralizedTime:
		_, err = e.time(true)
	}
	return err
}

// checkSegments applies X.690 9.2 to a constructed string: more than 1000
// octets in all, cut into primitive segments of 1000 but for the last.
func checkSegments(e Element) error {
	bad := fault(ReasonConstructed, "segments of a CER string are not of 1000 octets")
	tag := TagOctetString
	if e.Tag == TagBitString {
		tag = TagBitString
	}
	last, n := cerSegment, 0
	for rest := e.Content; len(rest) > 0; n++ {
		c, r, err := e.opts.parseAt(rest, e.depth+1)
		if err != nil {
			return err
		}
		if n >= e.opts.maxElements() {
			return errElements
		}
		if !c.IsUniversal(tag) || c.Constructed || last != cerSegment || len(c.Content) == 0 || len(c.Content) > cerSegment {
			return bad
		}
		last, rest = len(c.Content), r
	}
	if n < 2 {
		return bad
	}
	return nil
}

// describe names an element for error messages.
func describe(e Element) string {
	names := [...]string{"universal", "application", "context", "private"}
	return names[e.Class&3] + " " + strconv.FormatUint(uint64(e.Tag), 10)
}
