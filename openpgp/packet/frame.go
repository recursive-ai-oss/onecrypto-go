package packet

import (
	"bufio"
	"io"
	"math"

	"recursiveai.org/go/onecrypto/policy"
)

// Framing is how a packet header was encoded, kept so that the packet can be
// written back unchanged. The zero value is the usual form: the new format
// with the shortest definite length.
type Framing struct {
	// OldFormat selects the legacy packet format (RFC 9580 4.2.2).
	OldFormat bool
	// LengthOctets is the size of the (last) length field: 1, 2 or 5 in the
	// new format; 1, 2 or 4 in the old. Zero means the shortest, and in the
	// old format together with Indeterminate no length at all.
	LengthOctets uint8
	// Indeterminate marks an old format packet that runs to the end of the
	// data.
	Indeterminate bool
	// Partial holds the exponents of the partial body chunks that precede the
	// last part: a chunk is 1<<exponent octets (RFC 9580 4.2.1.4).
	Partial []uint8
}

// Header describes one packet in a stream.
type Header struct {
	Tag     Tag
	Framing Framing
	// Length is the body length, or -1 when the header does not give it
	// (partial or indeterminate lengths).
	Length int64
}

// Reader reads packets from a stream. Memory use does not depend on the size
// of the packets.
type Reader struct {
	r    *bufio.Reader
	body *bodyReader
	read int // packets read by ReadPacket
}

// NewReader returns a Reader of the binary (not armored) packets in r. It may
// read ahead of the packet it returns.
func NewReader(r io.Reader) *Reader {
	br, ok := r.(*bufio.Reader)
	if !ok {
		br = bufio.NewReader(r)
	}
	return &Reader{r: br}
}

// Next returns the next packet header and a reader of its body. The rest of
// the previous body is skipped, and its reader becomes invalid. At the end of
// the data the error is io.EOF. A body cut short makes the body reader, or the
// following call, return an error matching onecrypto.ErrFormat.
func (r *Reader) Next() (*Header, io.Reader, error) {
	if r.body != nil {
		if _, err := io.Copy(io.Discard, r.body); err != nil {
			return nil, nil, err
		}
		r.body = nil
	}
	ctb, err := r.r.ReadByte()
	if err != nil {
		return nil, nil, err
	}
	if ctb&0x80 == 0 {
		return nil, nil, malformed("packet header")
	}
	h := &Header{Length: -1}
	b := &bodyReader{r: r.r, framing: &h.Framing}
	if ctb&0x40 == 0 {
		h.Tag = Tag(ctb>>2) & 0x0f
		h.Framing.OldFormat = true
		if t := ctb & 3; t == 3 {
			if !h.Tag.isData() {
				return nil, nil, malformed("packet: indeterminate length")
			}
			h.Framing.Indeterminate = true
			b.indeterminate = true
		} else {
			n := 1 << t
			v, err := r.readUint(n)
			if err != nil {
				return nil, nil, err
			}
			h.Framing.LengthOctets = uint8(n)
			b.left, h.Length = int64(v), int64(v)
		}
	} else {
		h.Tag = Tag(ctb & 0x3f)
		n, size, partial, err := r.newLength()
		if err != nil {
			return nil, nil, err
		}
		b.left = n
		if partial {
			// RFC 9580 4.2.1.4: only data packets, and at least 512 octets
			// first.
			if !h.Tag.isData() || n < 512 {
				return nil, nil, malformed("packet: partial length")
			}
			h.Framing.Partial = []uint8{size}
			b.partial = true
		} else {
			h.Framing.LengthOctets = size
			h.Length = n
		}
	}
	if h.Tag == 0 {
		return nil, nil, malformed("packet: reserved tag")
	}
	r.body = b
	return h, b, nil
}

// ReadPacket reads and decodes the next packet, holding its body in memory. A
// body may not exceed l.MaxPacketSize, or l.MaxContentSize for the packets
// that carry message content, and the Reader reads no more than l.MaxPackets
// packets this way. The zero Limits means the defaults. At the end of the data
// the error is io.EOF.
func (r *Reader) ReadPacket(l policy.Limits) (*Framed, error) {
	l = l.WithDefaults()
	h, body, err := r.Next()
	if err != nil {
		return nil, err
	}
	if r.read++; r.read > l.MaxPackets {
		return nil, limited("packet count")
	}
	most := int64(l.MaxPacketSize)
	if h.Tag.isData() {
		most = l.MaxContentSize
	}
	if h.Length > most {
		return nil, limited("packet size")
	}
	// Not sized from the header, which may claim more than there is.
	data, err := io.ReadAll(io.LimitReader(body, min(most, math.MaxInt64-1)+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > most {
		return nil, limited("packet size")
	}
	p, err := Decode(h.Tag, data, l)
	if err != nil {
		return nil, err
	}
	return &Framed{Framing: h.Framing, Packet: p}, nil
}

func (r *Reader) readUint(n int) (uint32, error) {
	var v uint32
	for range n {
		c, err := r.r.ReadByte()
		if err != nil {
			return 0, truncated(err)
		}
		v = v<<8 | uint32(c)
	}
	return v, nil
}

// newLength reads a new format length. For a partial length size is the
// exponent, otherwise the number of octets of the length field.
func (r *Reader) newLength() (n int64, size uint8, partial bool, err error) {
	first, err := r.readUint(1)
	if err != nil {
		return 0, 0, false, err
	}
	switch {
	case first < 192:
		return int64(first), 1, false, nil
	case first < 224:
		second, err := r.readUint(1)
		return int64((first-192)<<8+second) + 192, 2, false, err
	case first < 255:
		e := uint8(first & 0x1f)
		return 1 << e, e, true, nil
	}
	v, err := r.readUint(4)
	return int64(v), 5, false, err
}

func truncated(err error) error {
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return malformed("packet: truncated")
	}
	return err
}

type bodyReader struct {
	r             *bufio.Reader
	framing       *Framing
	left          int64
	partial       bool
	indeterminate bool
	err           error
}

func (b *bodyReader) Read(p []byte) (int, error) {
	if b.err != nil {
		return 0, b.err
	}
	if b.indeterminate {
		n, err := b.r.Read(p)
		b.err = err
		return n, err
	}
	for b.left == 0 {
		if !b.partial {
			b.err = io.EOF
			return 0, b.err
		}
		n, size, partial, err := (&Reader{r: b.r}).newLength()
		if err != nil {
			b.err = err
			return 0, err
		}
		b.left, b.partial = n, partial
		if partial {
			// Each chunk costs one entry, so their number is bounded to keep
			// the header's memory constant for a very long stream.
			if len(b.framing.Partial) < maxRecordedChunks {
				b.framing.Partial = append(b.framing.Partial, size)
			} else {
				b.framing.Partial = b.framing.Partial[:maxRecordedChunks]
			}
		} else {
			b.framing.LengthOctets = size
		}
	}
	if int64(len(p)) > b.left {
		p = p[:b.left]
	}
	n, err := b.r.Read(p)
	b.left -= int64(n)
	// An EOF that comes with data is reported by the next read, unless the
	// packet is complete by then.
	if err != nil && (err != io.EOF || n == 0) {
		b.err = truncated(err)
		if n > 0 {
			return n, nil
		}
		return 0, b.err
	}
	return n, nil
}

// maxRecordedChunks bounds Framing.Partial of a streamed packet. In-memory
// parsing of a packet with more chunks is refused.
const maxRecordedChunks = 1 << 16

// Framed is a packet together with the way it was framed.
type Framed struct {
	Framing Framing
	Packet  Packet
}

// Parse reads every packet of binary data held in memory. The zero Limits
// means the defaults. The result aliases data except for bodies sent in
// partial chunks.
func Parse(data []byte, l policy.Limits) ([]*Framed, error) {
	l = limits(l)
	var out []*Framed
	for len(data) > 0 {
		if len(out) >= l.MaxPackets {
			return nil, limited("packet count")
		}
		tag, framing, body, rest, err := split(data, l)
		if err != nil {
			return nil, err
		}
		p, err := Decode(tag, body, l)
		if err != nil {
			return nil, err
		}
		out = append(out, &Framed{Framing: framing, Packet: p})
		data = rest
	}
	return out, nil
}

// split cuts the first packet off data.
func split(data []byte, l policy.Limits) (tag Tag, f Framing, body, rest []byte, err error) {
	c := &cursor{b: data}
	ctb := c.byte()
	if ctb&0x80 == 0 {
		return 0, f, nil, nil, malformed("packet header")
	}
	newLength := func() (n int, size uint8, partial bool) {
		first := int(c.byte())
		switch {
		case first < 192:
			return first, 1, false
		case first < 224:
			return (first-192)<<8 + int(c.byte()) + 192, 2, false
		case first < 255:
			e := uint8(first & 0x1f)
			return 1 << e, e, true
		}
		return int(int64(c.uint32())), 5, false
	}
	var joined []byte
	if ctb&0x40 == 0 {
		tag, f.OldFormat = Tag(ctb>>2)&0x0f, true
		switch t := ctb & 3; t {
		case 3:
			if !tag.isData() {
				return 0, f, nil, nil, malformed("packet: indeterminate length")
			}
			f.Indeterminate = true
			body = c.rest()
		default:
			n := 0
			for range 1 << t {
				n = n<<8 | int(c.byte())
			}
			f.LengthOctets = 1 << t
			body = c.take(n)
		}
	} else {
		tag = Tag(ctb & 0x3f)
		n, size, partial := newLength()
		if partial {
			if !tag.isData() || n < 512 {
				return 0, f, nil, nil, malformed("packet: partial length")
			}
			for partial && !c.bad {
				if len(f.Partial) >= maxRecordedChunks {
					return 0, f, nil, nil, limited("partial chunk count")
				}
				f.Partial = append(f.Partial, size)
				joined = append(joined, c.take(n)...)
				n, size, partial = newLength()
			}
			body = append(joined, c.take(n)...)
		} else {
			body = c.take(n)
		}
		f.LengthOctets = size
	}
	if c.bad {
		return 0, f, nil, nil, malformed("packet: truncated")
	}
	if tag == 0 {
		return 0, f, nil, nil, malformed("packet: reserved tag")
	}
	max := int64(l.MaxPacketSize)
	if tag.isData() {
		max = l.MaxContentSize
	}
	if int64(len(body)) > max {
		return 0, f, nil, nil, limited("packet size")
	}
	return tag, f, body, c.b, nil
}

// Append appends the packet as it was framed. A packet as returned by Parse
// comes out byte for byte.
func Append(dst []byte, p *Framed) ([]byte, error) {
	body, err := p.Packet.AppendBody(nil)
	if err != nil {
		return nil, err
	}
	return appendFramed(dst, p.Packet.Tag(), p.Framing, body)
}

// AppendPacket appends the packet in the new format with a definite length.
func AppendPacket(dst []byte, p Packet) ([]byte, error) {
	return Append(dst, &Framed{Packet: p})
}

func appendFramed(dst []byte, tag Tag, f Framing, body []byte) ([]byte, error) {
	bad := malformed("framing: the packet cannot be encoded this way")
	if tag == 0 || tag > 63 {
		return nil, bad
	}
	n := len(body)
	if int64(n) > 0xffffffff {
		return nil, bad
	}
	if f.OldFormat {
		if tag > 15 || len(f.Partial) > 0 {
			return nil, bad
		}
		if f.Indeterminate {
			return append(append(dst, 0x80|byte(tag)<<2|3), body...), nil
		}
		size := f.LengthOctets
		if size == 0 {
			size = 4
			if n < 1<<8 {
				size = 1
			} else if n < 1<<16 {
				size = 2
			}
		}
		t := byte(0)
		switch size {
		case 1:
		case 2:
			t = 1
		case 4:
			t = 2
		default:
			return nil, bad
		}
		if size < 4 && n >= 1<<(8*size) {
			return nil, bad
		}
		dst = append(dst, 0x80|byte(tag)<<2|t)
		for i := int(size) - 1; i >= 0; i-- {
			dst = append(dst, byte(n>>(8*i)))
		}
		return append(dst, body...), nil
	}
	dst = append(dst, 0xc0|byte(tag))
	for _, e := range f.Partial {
		if e > 30 || 1<<e > len(body) {
			return nil, bad
		}
		dst = append(append(dst, 224+e), body[:1<<e]...)
		body = body[1<<e:]
	}
	n = len(body)
	size := f.LengthOctets
	if size == 0 {
		size = 5
		if n < 192 {
			size = 1
		} else if n < 8384 {
			size = 2
		}
	}
	switch {
	case size == 1 && n < 192:
		dst = append(dst, byte(n))
	case size == 2 && n >= 192 && n < 8384:
		dst = append(dst, byte((n-192)>>8+192), byte(n-192))
	case size == 5:
		dst = be32(append(dst, 0xff), uint32(n))
	default:
		return nil, bad
	}
	return append(dst, body...), nil
}
