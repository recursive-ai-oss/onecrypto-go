package der

import (
	"encoding/asn1"
	"math"
	"math/big"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// maxOIDLen bounds the content octets of an OBJECT IDENTIFIER.
const maxOIDLen = 128

// maxBigIntLen bounds the content octets of an INTEGER returned by BigInt:
// enough for a 65536-bit RSA modulus, and short of the sizes where arithmetic
// on an attacker's number becomes expensive.
const maxBigIntLen = 8193

func (e Element) want(tag uint32) error {
	// Implicitly tagged values keep their type's encoding under another class.
	if e.Class == ClassUniversal && e.Tag != tag {
		return fault(ReasonUnexpectedTag, "unexpected "+describe(e))
	}
	return nil
}

func (e Element) primitive(tag uint32) error {
	if err := e.want(tag); err != nil {
		return err
	}
	if e.Constructed {
		return fault(ReasonConstructed, "element must be primitive")
	}
	return nil
}

// The value accessors below accept the universal tag of their type, or any
// non-universal tag, so that they read implicitly tagged fields. The caller
// checks the tag it expects.

// Bool returns the value of a BOOLEAN.
func (e Element) Bool() (bool, error) {
	if err := e.primitive(TagBoolean); err != nil {
		return false, err
	}
	if len(e.Content) != 1 {
		return false, syntax("BOOLEAN length")
	}
	return e.Content[0] != 0, nil
}

// integer returns the content of an INTEGER or ENUMERATED after checking that
// it is in its shortest form (X.690 8.3.2).
func (e Element) integer() ([]byte, error) {
	tag := TagInteger
	if e.IsUniversal(TagEnumerated) {
		tag = TagEnumerated
	}
	if err := e.primitive(tag); err != nil {
		return nil, err
	}
	c := e.Content
	if len(c) == 0 {
		return nil, syntax("empty INTEGER")
	}
	if len(c) > 1 && (c[0] == 0 && c[1]&0x80 == 0 || c[0] == 0xff && c[1]&0x80 != 0) {
		return nil, fault(ReasonNotCanonical, "INTEGER is not minimal")
	}
	return c, nil
}

// Int64 returns the value of an INTEGER or ENUMERATED that fits an int64.
func (e Element) Int64() (int64, error) {
	c, err := e.integer()
	if err != nil {
		return 0, err
	}
	if len(c) > 8 {
		return 0, fault(ReasonRange, "INTEGER too large")
	}
	var v int64
	if c[0]&0x80 != 0 {
		v = -1
	}
	for _, o := range c {
		v = v<<8 | int64(o)
	}
	return v, nil
}

// BigInt returns the value of an INTEGER of at most 65536 bits. It is meant
// for public values: its running time depends on the value.
func (e Element) BigInt() (*big.Int, error) {
	c, err := e.integer()
	if err != nil {
		return nil, err
	}
	if len(c) > maxBigIntLen {
		return nil, &LimitError{Limit: LimitInteger}
	}
	v := new(big.Int).SetBytes(c)
	if c[0]&0x80 != 0 {
		v.Sub(v, new(big.Int).Lsh(big.NewInt(1), uint(8*len(c))))
	}
	return v, nil
}

// Uint64 returns the value of a non-negative INTEGER or ENUMERATED that fits a
// uint64.
func (e Element) Uint64() (uint64, error) {
	c, err := e.Unsigned()
	if err != nil {
		return 0, err
	}
	if len(c) > 8 {
		return 0, fault(ReasonRange, "INTEGER too large")
	}
	var v uint64
	for _, o := range c {
		v = v<<8 | uint64(o)
	}
	return v, nil
}

// Unsigned returns the magnitude of a non-negative INTEGER or ENUMERATED as
// big-endian octets without a leading zero; zero is the single octet 0. The
// result aliases the input. A negative value is an error. It does no arithmetic
// on the value, but its sign and its first octet decide what it does.
func (e Element) Unsigned() ([]byte, error) {
	c, err := e.integer()
	if err != nil {
		return nil, err
	}
	if c[0]&0x80 != 0 {
		return nil, fault(ReasonRange, "INTEGER is negative")
	}
	if len(c) > 1 && c[0] == 0 {
		c = c[1:]
	}
	return c, nil
}

// Null checks that the element is a NULL.
func (e Element) Null() error {
	if err := e.primitive(TagNull); err != nil {
		return err
	}
	if len(e.Content) != 0 {
		return syntax("NULL has content")
	}
	return nil
}

// OID returns the value of an OBJECT IDENTIFIER. Arcs above 2^31-1 are
// rejected.
func (e Element) OID() (asn1.ObjectIdentifier, error) {
	if err := e.checkOID(); err != nil {
		return nil, err
	}
	oid := make(asn1.ObjectIdentifier, 0, len(e.Content)+1)
	var v uint64
	for _, c := range e.Content {
		v = v<<7 | uint64(c&0x7f)
		if c&0x80 != 0 {
			continue
		}
		if len(oid) == 0 {
			a := min(v/40, 2)
			oid = append(oid, int(a), int(v-a*40))
		} else {
			oid = append(oid, int(v))
		}
		v = 0
	}
	return oid, nil
}

// checkOID is what [Element.OID] refuses, found without building the value.
func (e Element) checkOID() error {
	if err := e.primitive(TagOID); err != nil {
		return err
	}
	if len(e.Content) == 0 || len(e.Content) > maxOIDLen {
		return syntax("OBJECT IDENTIFIER length")
	}
	var v uint64
	start := true
	for i, c := range e.Content {
		// X.690 8.19.2: a subidentifier does not start with 0x80.
		if start && c == 0x80 {
			return fault(ReasonNotCanonical, "OBJECT IDENTIFIER is not minimal")
		}
		v = v<<7 | uint64(c&0x7f)
		if v > math.MaxInt32 {
			return syntax("OBJECT IDENTIFIER arc too large")
		}
		if start = c&0x80 == 0; start {
			v = 0
		} else if i == len(e.Content)-1 {
			return syntax("truncated OBJECT IDENTIFIER")
		}
	}
	return nil
}

// segments calls emit with the content of each primitive segment of a
// constructed string, in order, without recursing. Every segment, at any depth,
// has the universal tag segment (X.690 8.6.4, 8.7.3, 8.23).
func (e Element) segments(segment uint32, emit func([]byte) error) error {
	nesting := e.opts.MaxStringNesting
	stack := [][]byte{e.Content}
	for n := 0; len(stack) > 0; {
		top := stack[len(stack)-1]
		if len(top) == 0 {
			stack = stack[:len(stack)-1]
			continue
		}
		c, rest, err := e.opts.parseAt(top, e.depth+len(stack))
		if err != nil {
			return err
		}
		if n++; n > e.opts.maxElements() {
			return errElements
		}
		stack[len(stack)-1] = rest
		if !c.IsUniversal(segment) {
			return fault(ReasonUnexpectedTag, "constructed string holds another type")
		}
		if c.Constructed {
			if e.depth+len(stack) >= e.opts.maxDepth() {
				return errDepth
			}
			if nesting > 0 && len(stack) >= nesting {
				return &LimitError{Limit: LimitStringNesting}
			}
			stack = append(stack, c.Content)
			continue
		}
		if err := emit(c.Content); err != nil {
			return err
		}
	}
	return nil
}

// join appends the segments of a constructed string of octets to dst, keeping
// within MaxCopied.
func (e Element) join(dst []byte) ([]byte, error) {
	err := e.segments(TagOctetString, func(p []byte) error {
		if e.opts.MaxCopied > 0 && len(p) > e.opts.MaxCopied-len(dst) {
			return &LimitError{Limit: LimitCopied}
		}
		dst = append(dst, p...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return dst, nil
}

// BitString returns the octets of a BIT STRING and the number of unused bits in
// the last one, joining the segments of a constructed (BER) one. A primitive
// value aliases the input.
func (e Element) BitString() (bits []byte, unused int, err error) {
	if err := e.want(TagBitString); err != nil {
		return nil, 0, err
	}
	bad := func() error { return syntax("BIT STRING") }
	valid := func(c []byte) bool { return len(c) > 0 && c[0] <= 7 && (len(c) > 1 || c[0] == 0) }
	if !e.Constructed {
		if !valid(e.Content) {
			return nil, 0, bad()
		}
		return e.Content[1:], int(e.Content[0]), nil
	}
	err = e.segments(TagBitString, func(p []byte) error {
		// Only the last segment may end inside an octet (X.690 8.6.4.1).
		if !valid(p) || unused != 0 {
			return bad()
		}
		if e.opts.MaxCopied > 0 && len(p)-1 > e.opts.MaxCopied-len(bits) {
			return &LimitError{Limit: LimitCopied}
		}
		bits, unused = append(bits, p[1:]...), int(p[0])
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	return bits, unused, nil
}

// OctetString returns the value of an OCTET STRING, joining the segments of a
// constructed (BER) one. A primitive value aliases the input.
func (e Element) OctetString() ([]byte, error) {
	if err := e.want(TagOctetString); err != nil {
		return nil, err
	}
	if !e.Constructed {
		return e.Content, nil
	}
	return e.join(nil)
}

// Time returns the value of a UTCTime or GeneralizedTime in UTC. A UTCTime
// year 50 to 99 means 1950 to 1999 (RFC 5280 4.1.2.5.1). Times without a zone
// are rejected.
func (e Element) Time() (time.Time, error) { return e.time(false) }

func (e Element) time(strict bool) (time.Time, error) {
	if e.Class != ClassUniversal || e.Constructed || e.Tag != TagUTCTime && e.Tag != TagGeneralizedTime {
		return time.Time{}, syntax("not a time")
	}
	s := string(e.Content)
	bad := func() error { return syntax("malformed time") }
	digits := func(n int) (int, bool) {
		if len(s) < n {
			return 0, false
		}
		v := 0
		for i := range n {
			if s[i] < '0' || s[i] > '9' {
				return 0, false
			}
			v = v*10 + int(s[i]-'0')
		}
		s = s[n:]
		return v, true
	}
	isDigit := func() bool { return len(s) > 0 && s[0] >= '0' && s[0] <= '9' }
	var year int
	var ok bool
	if e.Tag == TagUTCTime {
		year, ok = digits(2)
		if year < 50 {
			year += 2000
		} else {
			year += 1900
		}
	} else {
		year, ok = digits(4)
	}
	if !ok {
		return time.Time{}, bad()
	}
	var f [5]int // month, day, hour, minute, second
	for i := range 4 {
		if f[i], ok = digits(2); !ok {
			return time.Time{}, bad()
		}
	}
	hasSeconds := isDigit()
	if hasSeconds {
		if f[4], ok = digits(2); !ok {
			return time.Time{}, bad()
		}
	}
	nanos := 0
	if e.Tag == TagGeneralizedTime && len(s) > 0 && (s[0] == '.' || s[0] == ',') {
		if !hasSeconds || strict && s[0] == ',' {
			return time.Time{}, bad()
		}
		s = s[1:]
		n, scale, last := 0, 100000000, byte(0)
		for ; isDigit(); n++ {
			nanos += int(s[0]-'0') * scale
			scale /= 10
			last = s[0]
			s = s[1:]
		}
		if n == 0 || strict && last == '0' {
			return time.Time{}, bad()
		}
	}
	offset := 0
	switch {
	case s == "Z":
	case len(s) == 5 && (s[0] == '+' || s[0] == '-') && !strict:
		sign := 1
		if s[0] == '-' {
			sign = -1
		}
		s = s[1:]
		h, ok1 := digits(2)
		m, ok2 := digits(2)
		if !ok1 || !ok2 || h > 23 || m > 59 {
			return time.Time{}, bad()
		}
		offset = sign * (h*3600 + m*60)
	default:
		return time.Time{}, bad()
	}
	if strict && !hasSeconds {
		return time.Time{}, bad()
	}
	t := time.Date(year, time.Month(f[0]), f[1], f[2], f[3], f[4], nanos, time.UTC)
	// time.Date normalises out-of-range fields; reject them instead.
	if int(t.Month()) != f[0] || t.Day() != f[1] || t.Hour() != f[2] || t.Minute() != f[3] || t.Second() != f[4] {
		return time.Time{}, bad()
	}
	return t.Add(-time.Duration(offset) * time.Second), nil
}

// Text returns the value of a character string as UTF-8, joining the segments
// of a constructed (BER) one. It reads UTF8String, NumericString,
// PrintableString, IA5String, VisibleString, BMPString, UniversalString and
// T61String (taken as ISO 8859-1, as certificates use it).
//
// It accepts any ASCII character in the ASCII types, because certificates in
// use break their alphabets. [Element.StrictText] does not.
func (e Element) Text() (string, error) {
	if e.Class != ClassUniversal {
		return "", syntax("not a string type")
	}
	switch e.Tag {
	case TagUTF8String, TagNumericString, TagPrintableString, TagIA5String, TagVisibleString, TagT61String,
		TagBMPString, TagUniversalString:
	default:
		return "", syntax("not a string type")
	}
	c := e.Content
	if e.Constructed {
		var err error
		if c, err = e.join(nil); err != nil {
			return "", err
		}
	}
	bad := func() error { return syntax("malformed string") }
	switch e.Tag {
	case TagUTF8String:
		if !utf8.Valid(c) {
			return "", bad()
		}
		return string(c), nil
	case TagT61String:
		var b strings.Builder
		for _, o := range c {
			b.WriteRune(rune(o))
		}
		return b.String(), nil
	case TagBMPString:
		if len(c)%2 != 0 {
			return "", bad()
		}
		u := make([]uint16, len(c)/2)
		for i := range u {
			u[i] = uint16(c[2*i])<<8 | uint16(c[2*i+1])
		}
		return string(utf16.Decode(u)), nil
	case TagUniversalString:
		if len(c)%4 != 0 {
			return "", bad()
		}
		var b strings.Builder
		for i := 0; i < len(c); i += 4 {
			r := rune(c[i])<<24 | rune(c[i+1])<<16 | rune(c[i+2])<<8 | rune(c[i+3])
			if !utf8.ValidRune(r) {
				return "", bad()
			}
			b.WriteRune(r)
		}
		return b.String(), nil
	}
	for _, o := range c {
		if o >= 0x80 {
			return "", bad()
		}
	}
	return string(c), nil
}

// StrictText is [Element.Text] with the character repertoire of X.680 clause 41
// enforced on NumericString, PrintableString, VisibleString and BMPString.
func (e Element) StrictText() (string, error) {
	s, err := e.Text()
	if err != nil {
		return "", err
	}
	var allowed func(rune) bool
	switch e.Tag {
	case TagNumericString:
		allowed = isNumeric
	case TagPrintableString:
		allowed = isPrintable
	case TagVisibleString:
		allowed = isVisible
	case TagBMPString:
		// Surrogates are not characters of the Basic Multilingual Plane, and
		// decoding turns an unpaired one into U+FFFD.
		c := e.Content
		if e.Constructed {
			if c, err = e.join(nil); err != nil {
				return "", err
			}
		}
		for i := 0; i < len(c); i += 2 {
			if c[i]&0xf8 == 0xd8 {
				return "", syntax("surrogate in BMPString")
			}
		}
		return s, nil
	default:
		return s, nil
	}
	for _, r := range s {
		if !allowed(r) {
			return "", syntax("character outside the string type")
		}
	}
	return s, nil
}

func isNumeric(r rune) bool { return r >= '0' && r <= '9' || r == ' ' }

func isVisible(r rune) bool { return r >= 0x20 && r <= 0x7e }

func isPrintable(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(" '()+,-./:=?", r)
}
