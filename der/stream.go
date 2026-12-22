package der

import (
	"bufio"
	"bytes"
	"errors"
	"io"
)

// Header is the identifier and length of an element met by a [Reader].
type Header struct {
	Class       Class
	Tag         uint32
	Constructed bool
	// Indefinite is true for the BER indefinite length.
	Indefinite bool
	// Length is the number of content octets, or -1 when Indefinite.
	Length int64
	// Offset is the position of the element in the stream.
	Offset int64
	// Size is the number of identifier and length octets.
	Size int
}

// Is reports whether the header has the given class and tag.
func (h Header) Is(class Class, tag uint32) bool { return h.Class == class && h.Tag == tag }

type frame struct {
	end int64 // offset one past the content, or -1 for an indefinite length
}

// Reader reads a BER stream element by element in constant memory. Next
// returns the header of the following element at the current level; the caller
// then enters it, reads its content, buffers it whole or ignores it, in which
// case the following Next skips it.
//
// A stream that ends inside an element is reported as a SyntaxError, never as
// a clean end.
type Reader struct {
	r       *bufio.Reader
	opts    Options
	pos     int64
	stack   []frame
	pending bool
	header  Header
	raw     []byte // identifier and length octets of the pending element
	capture *bytes.Buffer
	max     int
	err     error
}

// NewReader returns a Reader of r. With the DER or CER option, each header is
// held to those rules as it is read, and [Reader.Element] applies them to the
// whole element. The values of elements that are skipped or read through
// [Reader.OctetString] are not examined, nor is the order of a SET OF read
// element by element.
func NewReader(r io.Reader, opts Options) *Reader {
	return &Reader{r: bufio.NewReader(r), opts: opts}
}

// Depth returns the number of constructed elements currently entered.
func (r *Reader) Depth() int { return len(r.stack) }

func (r *Reader) fail(err error) error {
	if r.err == nil {
		r.err = err
	}
	return r.err
}

func (r *Reader) ioError(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return r.fail(errTruncated)
	}
	return r.fail(err)
}

func (r *Reader) record(p []byte) error {
	if r.capture == nil {
		return nil
	}
	if len(p) > r.max-r.capture.Len() {
		return r.fail(&LimitError{Limit: LimitElementSize})
	}
	r.capture.Write(p)
	return nil
}

func (r *Reader) readFull(p []byte) error {
	n, err := io.ReadFull(r.r, p)
	r.pos += int64(n)
	if err != nil {
		return r.ioError(err)
	}
	return r.record(p)
}

// Next reads the header of the next element at the current level, skipping
// what is left of the previous one. It returns io.EOF at the end of the level
// (of the stream, at the top level).
func (r *Reader) Next() (Header, error) {
	if r.err != nil {
		return Header{}, r.err
	}
	if r.pending {
		if err := r.Skip(); err != nil {
			return Header{}, err
		}
	}
	if n := len(r.stack); n > 0 {
		if end := r.stack[n-1].end; end >= 0 {
			if r.pos >= end {
				return Header{}, io.EOF
			}
		} else {
			p, err := r.r.Peek(2)
			if err != nil {
				return Header{}, r.ioError(err)
			}
			if isEOC(p) {
				return Header{}, io.EOF
			}
		}
	} else if _, err := r.r.Peek(1); err != nil {
		if errors.Is(err, io.EOF) {
			return Header{}, io.EOF
		}
		return Header{}, r.fail(err)
	}

	start := r.pos
	// Gather identifier and length octets one at a time, then decode them.
	raw := r.raw[:0]
	var one [1]byte
	read := func() error {
		if err := r.readFull(one[:]); err != nil {
			return err
		}
		raw = append(raw, one[0])
		return nil
	}
	if err := read(); err != nil {
		return Header{}, err
	}
	if raw[0]&0x1f == 0x1f {
		for {
			if err := read(); err != nil {
				return Header{}, err
			}
			if raw[len(raw)-1]&0x80 == 0 {
				break
			}
			if len(raw) > 6 {
				return Header{}, r.fail(fault(ReasonTag, "tag number too large"))
			}
		}
	}
	if err := read(); err != nil {
		return Header{}, err
	}
	if l := raw[len(raw)-1]; l > 0x80 && l != 0xff {
		for range int(l & 0x7f) {
			if err := read(); err != nil {
				return Header{}, err
			}
		}
	}
	r.raw = raw
	// parseHeader wants at least two octets, which every header has.
	h, err := parseHeader(raw)
	if err == nil {
		err = r.opts.checkHeader(h)
	}
	if err != nil {
		return Header{}, r.fail(locate(err, int(start)))
	}
	if m := int64(r.opts.MaxSize); m > 0 && (r.pos > m || !h.indefinite && h.length > m-r.pos) {
		return Header{}, r.fail(locate(&LimitError{Limit: LimitSize}, int(start)))
	}
	r.header = Header{Class: h.class, Tag: h.tag, Constructed: h.constructed, Indefinite: h.indefinite, Length: h.length, Offset: start, Size: h.size}
	if h.indefinite {
		r.header.Length = -1
	}
	if n := len(r.stack); n > 0 && r.stack[n-1].end >= 0 {
		left := r.stack[n-1].end - r.pos
		if left < 0 || !h.indefinite && h.length > left {
			return Header{}, r.fail(fault(ReasonLength, "element overruns its parent"))
		}
	}
	r.pending = true
	return r.header, nil
}

// Enter descends into the constructed element Next returned.
func (r *Reader) Enter() error {
	if r.err != nil {
		return r.err
	}
	if !r.pending || !r.header.Constructed {
		return r.fail(fault(ReasonConstructed, "expected a constructed element"))
	}
	if len(r.stack)+1 >= r.opts.maxDepth() {
		return r.fail(errDepth)
	}
	end := int64(-1)
	if !r.header.Indefinite {
		end = r.pos + r.header.Length
		if end < r.pos {
			return r.fail(fault(ReasonLength, "length too large"))
		}
	}
	r.stack = append(r.stack, frame{end: end})
	r.pending = false
	return nil
}

// Exit skips what is left of the entered element and returns to its parent.
func (r *Reader) Exit() error {
	if len(r.stack) == 0 {
		return r.fail(syntax("no element to leave"))
	}
	for {
		if _, err := r.Next(); err == io.EOF {
			break
		} else if err != nil {
			return err
		}
	}
	return r.leave()
}

// leave pops a level that has been read to its end.
func (r *Reader) leave() error {
	top := r.stack[len(r.stack)-1]
	if top.end < 0 {
		var eoc [2]byte
		if err := r.readFull(eoc[:]); err != nil {
			return err
		}
		if r.opts.MaxSize > 0 && r.pos > int64(r.opts.MaxSize) {
			return r.fail(&LimitError{Limit: LimitSize})
		}
	} else if r.pos != top.end {
		return r.fail(fault(ReasonLength, "element overruns its parent"))
	}
	r.stack = r.stack[:len(r.stack)-1]
	return nil
}

func (r *Reader) discard(n int64) error {
	var buf [4096]byte
	for n > 0 {
		c := min(n, int64(len(buf)))
		if err := r.readFull(buf[:c]); err != nil {
			return err
		}
		n -= c
	}
	return nil
}

// Skip passes over the element Next returned.
func (r *Reader) Skip() error {
	if r.err != nil {
		return r.err
	}
	if !r.pending {
		return nil
	}
	if !r.header.Indefinite {
		r.pending = false
		return r.discard(r.header.Length)
	}
	// An indefinite element can only be measured by walking it. The levels are
	// kept on the reader's stack, so depth costs no recursion.
	level := len(r.stack)
	if err := r.Enter(); err != nil {
		return err
	}
	for len(r.stack) > level {
		h, err := r.Next()
		switch {
		case err == io.EOF:
			if err := r.leave(); err != nil {
				return err
			}
		case err != nil:
			return err
		case h.Indefinite:
			if err := r.Enter(); err != nil {
				return err
			}
		default:
			r.pending = false
			if err := r.discard(h.Length); err != nil {
				return err
			}
		}
	}
	return nil
}

// Element reads the whole element Next returned, refusing one that is longer
// than max octets.
func (r *Reader) Element(max int) (Element, error) {
	if r.err != nil {
		return Element{}, r.err
	}
	if !r.pending {
		return Element{}, r.fail(syntax("no element to read"))
	}
	if len(r.raw) > max || !r.header.Indefinite && r.header.Length > int64(max-len(r.raw)) {
		return Element{}, r.fail(&LimitError{Limit: LimitElementSize})
	}
	// The buffer grows with what arrives, not with what a header claims.
	buf := bytes.NewBuffer(append([]byte(nil), r.raw...))
	r.capture, r.max = buf, max
	err := r.Skip()
	r.capture = nil
	if err != nil {
		return Element{}, err
	}
	e, rest, err := r.opts.parseAt(buf.Bytes(), len(r.stack))
	if err == nil && len(rest) != 0 {
		err = syntax("element does not parse")
	}
	if err == nil && (r.opts.DER || r.opts.CER) {
		err = checkDER(e)
	}
	if err != nil {
		return Element{}, r.fail(locate(err, int(r.header.Offset)))
	}
	return e, nil
}

// OctetString returns a reader of the value of the OCTET STRING Next
// returned, whatever its tag, joining the segments of a constructed one. The
// value must be read to io.EOF before the Reader is used again.
func (r *Reader) OctetString() io.Reader {
	o := &octetReader{r: r}
	switch {
	case r.err != nil:
		o.err = r.err
	case !r.pending:
		o.err = r.fail(syntax("no element to read"))
	case !r.header.Constructed:
		o.left = r.header.Length
		r.pending = false
	default:
		o.level = len(r.stack)
		o.err = r.Enter()
		o.nested = true
	}
	return o
}

type octetReader struct {
	r      *Reader
	left   int64
	level  int
	nested bool
	err    error
}

func (o *octetReader) Read(p []byte) (int, error) {
	for {
		if o.err != nil {
			return 0, o.err
		}
		if o.left > 0 {
			if len(p) == 0 {
				return 0, nil
			}
			n, err := o.r.r.Read(p[:min(int64(len(p)), o.left)])
			o.left -= int64(n)
			o.r.pos += int64(n)
			if rerr := o.r.record(p[:n]); rerr != nil {
				o.err = rerr
				return 0, rerr
			}
			if err != nil && (err != io.EOF || o.left > 0) {
				o.err = o.r.ioError(err)
			}
			if n > 0 {
				return n, nil
			}
			continue
		}
		if !o.nested || len(o.r.stack) == o.level {
			o.err = io.EOF
			continue
		}
		h, err := o.r.Next()
		switch {
		case err == io.EOF:
			o.err = o.r.leave()
		case err != nil:
			o.err = err
		case !h.Is(ClassUniversal, TagOctetString):
			o.err = o.r.fail(syntax("constructed OCTET STRING holds another type"))
		case h.Constructed && o.r.opts.MaxStringNesting > 0 && len(o.r.stack)-o.level >= o.r.opts.MaxStringNesting:
			o.err = o.r.fail(&LimitError{Limit: LimitStringNesting})
		case h.Constructed:
			o.err = o.r.Enter()
		default:
			o.left = h.Length
			o.r.pending = false
		}
	}
}

// Writer writes BER with indefinite lengths, for output whose size is not known
// when it starts. Elements written whole should be DER, for instance from a
// [Builder].
type Writer struct {
	w    io.Writer
	open int
	err  error
}

// NewWriter returns a Writer to w.
func NewWriter(w io.Writer) *Writer { return &Writer{w: w} }

// Write appends encoded elements unchanged.
func (w *Writer) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	n, err := w.w.Write(p)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	w.err = err
	return n, err
}

// Open starts a constructed element of indefinite length.
func (w *Writer) Open(class Class, tag uint32) error {
	_, err := w.Write(append(appendIdentifier(nil, class, tag, true), 0x80))
	if err == nil {
		w.open++
	}
	return err
}

// Close ends the innermost open element. It does not close the underlying
// writer.
func (w *Writer) Close() error {
	if w.open == 0 {
		return errors.New("der: no open element")
	}
	_, err := w.Write([]byte{0, 0})
	if err == nil {
		w.open--
	}
	return err
}

// OctetString opens a constructed OCTET STRING under the given tag and returns
// a writer of its value, emitted in segments of segment octets (64 KiB when
// segment is not positive). Closing it ends the element.
func (w *Writer) OctetString(class Class, tag uint32, segment int) (io.WriteCloser, error) {
	if segment <= 0 {
		segment = 64 << 10
	}
	if err := w.Open(class, tag); err != nil {
		return nil, err
	}
	return &segmentWriter{w: w, buf: make([]byte, 0, segment), level: w.open}, nil
}

type segmentWriter struct {
	w      *Writer
	buf    []byte
	level  int
	closed bool
}

func (s *segmentWriter) flush() error {
	if len(s.buf) == 0 {
		return nil
	}
	if _, err := s.w.Write(AppendHeader(nil, ClassUniversal, TagOctetString, false, len(s.buf))); err != nil {
		return err
	}
	_, err := s.w.Write(s.buf)
	s.buf = s.buf[:0]
	return err
}

func (s *segmentWriter) Write(p []byte) (int, error) {
	if s.closed {
		return 0, errors.New("der: write to a closed OCTET STRING")
	}
	n := 0
	for len(p) > 0 {
		c := min(len(p), cap(s.buf)-len(s.buf))
		s.buf = append(s.buf, p[:c]...)
		p, n = p[c:], n+c
		if len(s.buf) == cap(s.buf) {
			if err := s.flush(); err != nil {
				return n, err
			}
		}
	}
	return n, nil
}

func (s *segmentWriter) Close() error {
	if s.closed {
		return nil
	}
	if s.w.open != s.level {
		return errors.New("der: elements opened inside the OCTET STRING are still open")
	}
	s.closed = true
	if err := s.flush(); err != nil {
		return err
	}
	return s.w.Close()
}

// checkHeader applies to a header of a stream the rules of DER or CER that the
// header alone can break (X.690 9, 10).
func (o Options) checkHeader(h header) error {
	if !o.DER && !o.CER {
		return nil
	}
	switch {
	case o.DER && h.indefinite:
		return fault(ReasonLength, "DER forbids the indefinite length")
	case !h.indefinite && !h.minimal:
		return fault(ReasonNotCanonical, "length is not minimal")
	case !o.DER && h.constructed && !h.indefinite:
		return fault(ReasonLength, "CER requires the indefinite length for constructed elements")
	case o.DER && h.constructed && h.class == ClassUniversal && h.tag != TagSequence && h.tag != TagSet && !mayBeConstructed(h.tag):
		return fault(ReasonConstructed, "this type must be primitive under these rules")
	}
	return nil
}
