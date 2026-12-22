package openpgp

// Writers of packets whose length is not known when they start.

import (
	"io"

	"recursiveai.org/go/onecrypto/openpgp/packet"
)

// partialExponent is the size of a part, as a power of two: 64 KiB.
const partialExponent = 16

// partialWriter writes the body of one literal, compressed or encrypted data
// packet, in parts when it is long (RFC 9580 4.2.1.4).
type partialWriter struct {
	w       io.Writer
	tag     packet.Tag
	buf     []byte
	started bool
	err     error
}

func newPartialWriter(w io.Writer, tag packet.Tag) *partialWriter {
	return &partialWriter{w: w, tag: tag}
}

func (p *partialWriter) put(b ...[]byte) {
	for _, x := range b {
		if p.err == nil {
			_, p.err = p.w.Write(x)
		}
	}
}

func (p *partialWriter) head() []byte {
	if p.started {
		return nil
	}
	p.started = true
	return []byte{0xc0 | byte(p.tag)}
}

func (p *partialWriter) Write(b []byte) (int, error) {
	const size = 1 << partialExponent
	n := len(b)
	for len(b) > 0 && p.err == nil {
		// A full part is written only once more follows it, so that the last
		// one can carry the final length.
		if len(p.buf) == size {
			p.put(p.head(), []byte{224 + partialExponent}, p.buf)
			p.buf = p.buf[:0]
		}
		m := min(len(b), size-len(p.buf))
		p.buf = append(p.buf, b[:m]...)
		b = b[m:]
	}
	if p.err != nil {
		return 0, p.err
	}
	return n, nil
}

// Close writes the last part. It does not close the underlying writer.
func (p *partialWriter) Close() error {
	n := len(p.buf)
	var length []byte
	switch {
	case n < 192:
		length = []byte{byte(n)}
	case n < 8384:
		length = []byte{byte((n-192)>>8 + 192), byte(n - 192)}
	default:
		length = append([]byte{0xff}, be32(uint32(n))...)
	}
	p.put(p.head(), length, p.buf)
	return p.err
}

// writePacket writes one packet of definite length.
func writePacket(w io.Writer, p packet.Packet) error {
	b, err := packet.AppendPacket(nil, p)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}
