package packet

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"io"
	"math"
	"strings"
)

// The armor block types (RFC 9580 6.2).
const (
	ArmorMessage    = "PGP MESSAGE"
	ArmorPublicKey  = "PGP PUBLIC KEY BLOCK"
	ArmorPrivateKey = "PGP PRIVATE KEY BLOCK"
	ArmorSignature  = "PGP SIGNATURE"
)

// ArmorHeader is one "Key: Value" line of an armor block. Armor headers are
// not protected by anything.
type ArmorHeader struct{ Key, Value string }

// Bounds on the parts of a block that are held in memory.
const (
	maxArmorLine    = 1 << 20
	maxArmorHeaders = 64
	maxHeaderOctets = 64 << 10
)

// ArmorReader decodes one armored block as a stream. The CRC24 checksum is
// not checked: a wrong or missing one must not reject a message (RFC 9580
// 6.1).
type ArmorReader struct {
	// Type is the block type, such as ArmorMessage.
	Type    string
	Headers []ArmorHeader
	// Checksum reports, once the block has been read, whether it had a CRC24
	// line.
	Checksum bool

	r      *bufio.Reader
	strict bool
	// maxLine and left bound a line and the octets still to be read.
	maxLine int
	left    int64
	quad    []byte // base64 characters not yet decoded
	out     []byte
	padded  bool
	err     error
}

// ArmorOptions changes how armor is read. The zero value is lenient about what
// surrounds the block: text before and after it is ignored. A field that
// bounds something means, when zero, the default given beside it.
type ArmorOptions struct {
	// Strict refuses anything but white space around the block.
	Strict bool
	// UnknownTypes also reads blocks whose type starts with "PGP " but is not
	// one of RFC 9580 6.2, such as those of gpg --enarmor. Without it such a
	// block is malformed.
	UnknownTypes bool
	// MaxSize is the most octets of armored input read, text around the block
	// included. Zero means no bound: the reader holds a line at a time.
	MaxSize int64
	// MaxHeaders is the most armor header lines. Default 64.
	MaxHeaders int
	// MaxLineLength is the longest line in octets, its ending included.
	// Default 1 MiB.
	MaxLineLength int
}

// NewArmorReader reads up to the first armored block of r and returns a reader
// of its contents. A block that ends without its tail line is an error
// matching onecrypto.ErrFormat, never a clean end.
func NewArmorReader(r io.Reader, opts *ArmorOptions) (*ArmorReader, error) {
	br, ok := r.(*bufio.Reader)
	if !ok {
		br = bufio.NewReader(r)
	}
	var o ArmorOptions
	if opts != nil {
		o = *opts
	}
	if o.MaxSize <= 0 {
		o.MaxSize = math.MaxInt64
	}
	if o.MaxHeaders <= 0 {
		o.MaxHeaders = maxArmorHeaders
	}
	if o.MaxLineLength <= 0 {
		o.MaxLineLength = maxArmorLine
	}
	a := &ArmorReader{r: br, strict: o.Strict, maxLine: o.MaxLineLength, left: o.MaxSize}
	for a.Type == "" {
		line, err := a.line()
		if err != nil {
			if err == io.EOF {
				return nil, malformed("armor: no block")
			}
			return nil, err
		}
		if t, ok := armorLine(line, "BEGIN "); ok && strings.HasPrefix(t, "PGP ") && t != "PGP SIGNED MESSAGE" {
			if !o.UnknownTypes && t != ArmorMessage && t != ArmorPublicKey && t != ArmorPrivateKey && t != ArmorSignature {
				return nil, malformed("armor: unknown block type")
			}
			a.Type = t
		} else if a.strict && len(line) != 0 {
			return nil, malformed("armor: text before the block")
		}
	}
	total := 0
	for {
		line, err := a.line()
		if err != nil {
			return nil, truncated(err)
		}
		if len(line) == 0 {
			return a, nil
		}
		key, value, ok := strings.Cut(string(line), ":")
		if !ok || key == "" {
			return nil, malformed("armor header")
		}
		total += len(line)
		if len(a.Headers) >= o.MaxHeaders || total > maxHeaderOctets {
			return nil, limited("armor header")
		}
		a.Headers = append(a.Headers, ArmorHeader{Key: key, Value: strings.TrimPrefix(value, " ")})
	}
}

// line returns the next line without its ending and trailing white space.
func (a *ArmorReader) line() ([]byte, error) {
	line, err := readRawLine(a.r, a.maxLine)
	if err != nil {
		return nil, err
	}
	if a.left -= int64(len(line)); a.left < 0 {
		return nil, limited("armored size")
	}
	return trimLine(line), nil
}

// readLine reads a line of at most max octets and trims its end.
func readLine(r *bufio.Reader, max int) ([]byte, error) {
	line, err := readRawLine(r, max)
	return trimLine(line), err
}

func trimLine(line []byte) []byte { return bytes.TrimRight(line, " \t\r\n") }

// readRawLine reads a line of at most max octets, with its ending.
func readRawLine(r *bufio.Reader, max int) ([]byte, error) {
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		if len(line)+len(part) > max {
			return nil, limited("armor line length")
		}
		line = append(line, part...)
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil && (err != io.EOF || len(line) == 0) {
			return nil, err
		}
		return line, nil
	}
}

func armorLine(line []byte, kind string) (string, bool) {
	s, ok := strings.CutPrefix(string(line), "-----"+kind)
	if !ok {
		return "", false
	}
	return strings.CutSuffix(s, "-----")
}

// Read implements io.Reader.
func (a *ArmorReader) Read(p []byte) (int, error) {
	for len(a.out) == 0 {
		if a.err != nil {
			return 0, a.err
		}
		a.err = a.fill()
	}
	n := copy(p, a.out)
	a.out = a.out[n:]
	return n, nil
}

// fill decodes the next line, or ends the block.
func (a *ArmorReader) fill() error {
	line, err := a.line()
	if err != nil {
		return truncated(err)
	}
	if t, ok := armorLine(line, "END "); ok {
		if t != a.Type || len(a.quad) != 0 {
			return malformed("armor tail")
		}
		for a.strict {
			rest, err := a.line()
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
			if len(rest) != 0 {
				return malformed("armor: text after the block")
			}
		}
		return io.EOF
	}
	if a.Checksum {
		if len(line) != 0 {
			return malformed("armor: data after the checksum")
		}
		return nil
	}
	if len(line) == 5 && line[0] == '=' && len(a.quad) == 0 {
		a.Checksum = true
		return nil
	}
	for _, c := range line {
		if c != ' ' && c != '\t' {
			a.quad = append(a.quad, c)
		}
	}
	n := len(a.quad) &^ 3
	if n == 0 {
		return nil
	}
	if a.padded {
		return malformed("armor: data after padding")
	}
	buf := make([]byte, base64.StdEncoding.DecodedLen(n))
	m, err := base64.StdEncoding.Decode(buf, a.quad[:n])
	if err != nil {
		return malformed("armor: base64")
	}
	a.padded = a.quad[n-1] == '='
	a.quad = append(a.quad[:0], a.quad[n:]...)
	a.out = buf[:m]
	return nil
}

// Armor is a decoded armored block.
type Armor struct {
	Type    string
	Headers []ArmorHeader
	Data    []byte
	// Checksum reports that a CRC24 line was present.
	Checksum bool
}

// DecodeArmor decodes the first armored block of data.
func DecodeArmor(data []byte, opts *ArmorOptions) (*Armor, error) {
	r, err := NewArmorReader(bytes.NewReader(data), opts)
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	return &Armor{Type: r.Type, Headers: r.Headers, Data: b, Checksum: r.Checksum}, nil
}

// ArmorWriterOptions changes how armor is written.
type ArmorWriterOptions struct {
	Headers []ArmorHeader
	// Checksum writes a CRC24 line, which RFC 9580 advises against and some
	// old implementations want.
	Checksum bool
	// LineLength is the length of a line of data: a multiple of 4 up to 76.
	// Zero means 64.
	LineLength int
}

// NewArmorWriter returns a writer that armors into w, with LF line ends. Close
// must be called to finish the block; it does not close w.
func NewArmorWriter(w io.Writer, blockType string, opts *ArmorWriterOptions) (io.WriteCloser, error) {
	var o ArmorWriterOptions
	if opts != nil {
		o = *opts
	}
	if o.LineLength == 0 {
		o.LineLength = 64
	}
	bad := func(s string) bool { return strings.ContainsAny(s, "\r\n") }
	if o.LineLength < 4 || o.LineLength > 76 || o.LineLength%4 != 0 || !strings.HasPrefix(blockType, "PGP ") || bad(blockType) {
		return nil, malformed("armor options")
	}
	head := "-----BEGIN " + blockType + "-----\n"
	for _, h := range o.Headers {
		if h.Key == "" || bad(h.Key) || bad(h.Value) || strings.Contains(h.Key, ":") {
			return nil, malformed("armor header")
		}
		head += h.Key + ": " + h.Value + "\n"
	}
	if _, err := io.WriteString(w, head+"\n"); err != nil {
		return nil, err
	}
	return &armorWriter{w: w, blockType: blockType, o: o, crc: crcInit}, nil
}

type armorWriter struct {
	w         io.Writer
	blockType string
	o         ArmorWriterOptions
	crc       uint32
	buf       []byte // input not yet written
	err       error
	closed    bool
}

func (a *armorWriter) Write(p []byte) (int, error) {
	if a.closed {
		return 0, io.ErrClosedPipe
	}
	n := len(p)
	chunk := a.o.LineLength / 4 * 3
	for len(p) > 0 && a.err == nil {
		m := min(len(p), 1024*chunk-len(a.buf))
		a.crc = crc24(a.crc, p[:m])
		a.buf = append(a.buf, p[:m]...)
		p = p[m:]
		a.flush(len(a.buf) / chunk * chunk)
	}
	if a.err != nil {
		return 0, a.err
	}
	return n, nil
}

// flush writes n buffered octets as lines.
func (a *armorWriter) flush(n int) {
	chunk := a.o.LineLength / 4 * 3
	var out []byte
	for rest := a.buf[:n]; len(rest) > 0; {
		m := min(chunk, len(rest))
		out = base64.StdEncoding.AppendEncode(out, rest[:m])
		out = append(out, '\n')
		rest = rest[m:]
	}
	if len(out) > 0 && a.err == nil {
		_, a.err = a.w.Write(out)
	}
	a.buf = append(a.buf[:0], a.buf[n:]...)
}

// Close writes what is buffered, the checksum if asked and the tail line.
func (a *armorWriter) Close() error {
	if a.closed || a.err != nil {
		return a.err
	}
	a.closed = true
	a.flush(len(a.buf))
	tail := "-----END " + a.blockType + "-----\n"
	if a.o.Checksum {
		c := []byte{byte(a.crc >> 16), byte(a.crc >> 8), byte(a.crc)}
		tail = "=" + base64.StdEncoding.EncodeToString(c) + "\n" + tail
	}
	if a.err == nil {
		_, a.err = io.WriteString(a.w, tail)
	}
	return a.err
}

// The CRC24 of RFC 9580 6.1.1.
const crcInit = 0xb704ce

func crc24(crc uint32, p []byte) uint32 {
	for _, b := range p {
		crc ^= uint32(b) << 16
		for range 8 {
			crc <<= 1
			if crc&0x1000000 != 0 {
				crc ^= 0x1864cfb
			}
		}
	}
	return crc & 0xffffff
}
