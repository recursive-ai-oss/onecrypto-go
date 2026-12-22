package der

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"math"
	"math/big"
	"slices"
	"time"
	"unicode/utf8"
)

// AppendHeader appends identifier and definite length octets in their shortest
// form. A negative length is written as zero.
func AppendHeader(dst []byte, class Class, tag uint32, constructed bool, length int) []byte {
	dst = appendIdentifier(dst, class, tag, constructed)
	length = max(length, 0)
	if length < 0x80 {
		return append(dst, byte(length))
	}
	n := 0
	for v := length; v > 0; v >>= 8 {
		n++
	}
	dst = append(dst, 0x80|byte(n))
	for i := n - 1; i >= 0; i-- {
		dst = append(dst, byte(length>>(8*i)))
	}
	return dst
}

func appendIdentifier(dst []byte, class Class, tag uint32, constructed bool) []byte {
	id := byte(class&3) << 6
	if constructed {
		id |= 0x20
	}
	if tag < 0x1f {
		return append(dst, id|byte(tag))
	}
	return appendBase128(append(dst, id|0x1f), uint64(tag))
}

func appendBase128(dst []byte, v uint64) []byte {
	n := 1
	for x := v >> 7; x > 0; x >>= 7 {
		n++
	}
	for i := n - 1; i >= 0; i-- {
		o := byte(v>>(7*i)) & 0x7f
		if i > 0 {
			o |= 0x80
		}
		dst = append(dst, o)
	}
	return dst
}

// Builder writes DER. The zero value is ready to use. The first failure is
// remembered and reported by Bytes, so calls need no error checks of their own.
type Builder struct {
	buf []byte
	err error
}

// Bytes returns what was written, or the first error.
func (b *Builder) Bytes() ([]byte, error) {
	if b.err != nil {
		return nil, b.err
	}
	return b.buf, nil
}

func (b *Builder) fail(msg string) {
	if b.err == nil {
		b.err = errors.New("der: " + msg)
	}
}

// Raw appends already encoded elements unchanged.
func (b *Builder) Raw(encoded []byte) { b.buf = append(b.buf, encoded...) }

// Primitive appends a primitive element with the given content.
func (b *Builder) Primitive(class Class, tag uint32, content []byte) {
	b.buf = append(AppendHeader(b.buf, class, tag, false, len(content)), content...)
}

// Constructed appends a constructed element whose content is what f writes.
func (b *Builder) Constructed(class Class, tag uint32, f func(*Builder)) {
	var c Builder
	f(&c)
	b.add(class, tag, &c)
}

func (b *Builder) add(class Class, tag uint32, c *Builder) {
	if c.err != nil && b.err == nil {
		b.err = c.err
	}
	b.buf = append(AppendHeader(b.buf, class, tag, true, len(c.buf)), c.buf...)
}

// Sequence appends a SEQUENCE.
func (b *Builder) Sequence(f func(*Builder)) { b.Constructed(ClassUniversal, TagSequence, f) }

// Set appends a SET OF, with its elements in the order DER requires.
func (b *Builder) Set(f func(*Builder)) { b.SetOf(ClassUniversal, TagSet, f) }

// SetOf appends an implicitly tagged SET OF, sorting its elements.
func (b *Builder) SetOf(class Class, tag uint32, f func(*Builder)) {
	var c Builder
	f(&c)
	var items [][]byte
	o := Options{MaxElements: math.MaxInt32}
	for rest := c.buf; len(rest) > 0 && c.err == nil; {
		e, r, err := o.Parse(rest)
		if err != nil {
			c.err = err
			break
		}
		items = append(items, e.Raw)
		rest = r
	}
	slices.SortFunc(items, bytes.Compare)
	c.buf = bytes.Join(items, nil)
	b.add(class, tag, &c)
}

// Explicit appends a context-specific explicit tag around what f writes.
func (b *Builder) Explicit(tag uint32, f func(*Builder)) { b.Constructed(ClassContext, tag, f) }

// Bool appends a BOOLEAN.
func (b *Builder) Bool(v bool) {
	o := byte(0)
	if v {
		o = 0xff
	}
	b.Primitive(ClassUniversal, TagBoolean, []byte{o})
}

// Null appends a NULL.
func (b *Builder) Null() { b.Primitive(ClassUniversal, TagNull, nil) }

// Int64 appends an INTEGER.
func (b *Builder) Int64(v int64) { b.BigInt(big.NewInt(v)) }

// BigInt appends an INTEGER. It is meant for public values.
func (b *Builder) BigInt(v *big.Int) {
	if v == nil {
		b.fail("nil INTEGER")
		return
	}
	var c []byte
	switch v.Sign() {
	case 0:
		c = []byte{0}
	case 1:
		c = v.Bytes()
		if c[0]&0x80 != 0 {
			c = append([]byte{0}, c...)
		}
	default:
		// Two's complement of a negative value: invert (-v - 1).
		c = new(big.Int).Sub(new(big.Int).Neg(v), big.NewInt(1)).Bytes()
		for i := range c {
			c[i] ^= 0xff
		}
		if len(c) == 0 || c[0]&0x80 == 0 {
			c = append([]byte{0xff}, c...)
		}
	}
	b.Primitive(ClassUniversal, TagInteger, c)
}

// OID appends an OBJECT IDENTIFIER.
func (b *Builder) OID(oid asn1.ObjectIdentifier) {
	if len(oid) < 2 || oid[0] < 0 || oid[0] > 2 || oid[1] < 0 || oid[0] < 2 && oid[1] >= 40 {
		b.fail("invalid OBJECT IDENTIFIER")
		return
	}
	for _, a := range oid {
		if a < 0 || a > math.MaxInt32-80 {
			b.fail("invalid OBJECT IDENTIFIER")
			return
		}
	}
	c := appendBase128(nil, uint64(oid[0])*40+uint64(oid[1]))
	for _, a := range oid[2:] {
		c = appendBase128(c, uint64(a))
	}
	b.Primitive(ClassUniversal, TagOID, c)
}

// OctetString appends an OCTET STRING.
func (b *Builder) OctetString(v []byte) { b.Primitive(ClassUniversal, TagOctetString, v) }

// BitString appends a BIT STRING of whole octets.
func (b *Builder) BitString(v []byte) {
	b.buf = append(AppendHeader(b.buf, ClassUniversal, TagBitString, false, len(v)+1), 0)
	b.buf = append(b.buf, v...)
}

// UTF8String appends a UTF8String.
func (b *Builder) UTF8String(s string) {
	if !utf8.ValidString(s) {
		b.fail("invalid UTF-8")
		return
	}
	b.Primitive(ClassUniversal, TagUTF8String, []byte(s))
}

// PrintableString appends a PrintableString.
func (b *Builder) PrintableString(s string) {
	for i := range len(s) {
		c := s[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			bytes.IndexByte([]byte(" '()+,-./:=?"), c) >= 0
		if !ok {
			b.fail("character not allowed in PrintableString")
			return
		}
	}
	b.Primitive(ClassUniversal, TagPrintableString, []byte(s))
}

// IA5String appends an IA5String.
func (b *Builder) IA5String(s string) {
	for i := range len(s) {
		if s[i] >= 0x80 {
			b.fail("character not allowed in IA5String")
			return
		}
	}
	b.Primitive(ClassUniversal, TagIA5String, []byte(s))
}

// Time appends a UTCTime for the years 1950 to 2049 and a GeneralizedTime
// otherwise, as RFC 5280 4.1.2.5 and RFC 5652 11.3 require. Fractions of a
// second are dropped.
func (b *Builder) Time(t time.Time) {
	t = t.UTC()
	switch y := t.Year(); {
	case y >= 1950 && y < 2050:
		b.Primitive(ClassUniversal, TagUTCTime, []byte(t.Format("060102150405Z")))
	case y >= 0 && y <= 9999:
		b.Primitive(ClassUniversal, TagGeneralizedTime, []byte(t.Format("20060102150405Z")))
	default:
		b.fail("time out of range")
	}
}
