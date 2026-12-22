package cms

import "bytes"

// Without signed attributes a signature covers the content itself. With them
// it covers their DER encoding as a SET OF (RFC 5652 5.4). So the attributes
// of any signed message, sent as the content of a message without attributes,
// carry a signature that checks. attrSetDetector recognises such content as it
// streams past, in constant memory.

// The encoded contents of the content-type and message-digest identifiers.
var (
	encodedContentType   = []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03}
	encodedMessageDigest = []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04}
)

type attrSetState uint8

const (
	inSetHeader attrSetState = iota
	inAttributeHeader
	inTypeHeader
	inType
	inValues
	notAttributeSet
)

type attrSetDetector struct {
	state attrSetState
	// head collects the identifier and length octets being read, or the
	// attribute type.
	head []byte
	// set and attribute are the octets left in the outer SET and in the
	// current attribute; need is what is left of the type or the values.
	set, attribute, need uint64

	hasContentType, hasMessageDigest bool
}

// found reports whether what was written is a whole SET of attributes that
// holds a content type and a message digest.
func (d *attrSetDetector) found() bool {
	return d.state == inAttributeHeader && d.set == 0 && len(d.head) == 0 && d.hasContentType && d.hasMessageDigest
}

// header adds b to the header being read. It reports whether the header is
// complete, with the tag it requires and a definite length.
func (d *attrSetDetector) header(b, tag byte) (length, size uint64, done bool) {
	d.head = append(d.head, b)
	h := d.head
	switch {
	case h[0] != tag:
		d.state = notAttributeSet
	case len(h) == 1:
	case h[1] < 0x80:
		length, done = uint64(h[1]), true
	case h[1] == 0x80 || h[1] > 0x87:
		d.state = notAttributeSet
	case len(h) == 2+int(h[1]&0x7f):
		for _, o := range h[2:] {
			length = length<<8 | uint64(o)
		}
		done = true
	}
	if done {
		size = uint64(len(h))
		d.head = d.head[:0]
	}
	return length, size, done
}

// Write never fails.
func (d *attrSetDetector) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 && d.state != notAttributeSet {
		switch d.state {
		case inSetHeader:
			if length, _, done := d.header(p[0], 0x31); done {
				d.set, d.state = length, inAttributeHeader
			}
			p = p[1:]
		case inAttributeHeader:
			if d.set == 0 {
				d.state = notAttributeSet
				break
			}
			if length, size, done := d.header(p[0], 0x30); done {
				if size > d.set || length > d.set-size {
					d.state = notAttributeSet
					break
				}
				d.set -= size + length
				d.attribute, d.state = length, inTypeHeader
			}
			p = p[1:]
		case inTypeHeader:
			if length, size, done := d.header(p[0], 0x06); done {
				if size > d.attribute || length > d.attribute-size {
					d.state = notAttributeSet
					break
				}
				d.attribute -= size + length
				d.need, d.state = length, inType
				if length == 0 {
					d.state = notAttributeSet
				}
			}
			p = p[1:]
		case inType:
			c := min(uint64(len(p)), d.need)
			// Only identifiers of the two wanted lengths need keeping.
			if len(d.head) <= len(encodedContentType) {
				d.head = append(d.head, p[:min(c, 16)]...)
			}
			p, d.need = p[c:], d.need-c
			if d.need == 0 {
				d.hasContentType = d.hasContentType || bytes.Equal(d.head, encodedContentType)
				d.hasMessageDigest = d.hasMessageDigest || bytes.Equal(d.head, encodedMessageDigest)
				d.head = d.head[:0]
				d.need, d.state = d.attribute, inValues
				if d.need == 0 {
					d.state = inAttributeHeader
				}
			}
		case inValues:
			c := min(uint64(len(p)), d.need)
			p, d.need = p[c:], d.need-c
			if d.need == 0 {
				d.state = inAttributeHeader
			}
		}
	}
	// Anything after the SET means the content is something else.
	if len(p) > 0 {
		d.state = notAttributeSet
	}
	return n, nil
}
