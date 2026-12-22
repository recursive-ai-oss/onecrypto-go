package der

import (
	"bytes"
	"encoding/base64"
	"strconv"
	"strings"

	"recursiveai.org/go/onecrypto/internal/errs"
)

// PEMReason says why [PEMOptions.Decode] or [EncodePEM] refused its input.
type PEMReason string

// The reasons.
const (
	PEMNoBlock       PEMReason = "no-block"       // no BEGIN line
	PEMMissingEnd    PEMReason = "missing-end"    // a block without its END line
	PEMLabelMismatch PEMReason = "label-mismatch" // END names another label
	PEMLabel         PEMReason = "label"          // malformed label or boundary line
	PEMBase64        PEMReason = "base64"         // the body is not base64
	PEMLayout        PEMReason = "layout"         // line lengths or space strict parsing refuses
	PEMHeaders       PEMReason = "headers"        // headers, which strict parsing refuses
	PEMBadHeader     PEMReason = "header"         // a malformed header
	PEMText          PEMReason = "text"           // a control or non-ASCII character in a block
)

// PEMError reports malformed PEM. It matches onecrypto.ErrFormat. It never
// quotes the input.
type PEMError struct {
	Reason PEMReason
	// Line is the line of the input the fault was found on, starting at 1.
	Line int
}

func (e *PEMError) Error() string {
	if e.Reason == PEMNoBlock {
		return "der: no PEM block"
	}
	return "der: malformed PEM (" + string(e.Reason) + " at line " + strconv.Itoa(e.Line) + ")"
}

// Is reports whether target is the format category, or [ErrNoPEMBlock] for an
// error with that reason.
func (e *PEMError) Is(target error) bool {
	return target == errs.ErrFormat || e.Reason == PEMNoBlock && target == ErrNoPEMBlock
}

// ErrNoPEMBlock is matched by the error for input holding no further block, so
// that a loop over the blocks can tell its end from a broken one.
var ErrNoPEMBlock error = &PEMError{Reason: PEMNoBlock}

// PEMHeader is one header of RFC 1421 4.6, which RFC 7468 no longer has but
// encrypted private keys written by OpenSSL still do.
type PEMHeader struct{ Name, Value string }

// PEMBlock is one block of textual encoding.
type PEMBlock struct {
	Label   string
	Headers []PEMHeader
	Data    []byte
}

// Header returns the value of the first header with the name.
func (b *PEMBlock) Header(name string) (string, bool) {
	for _, h := range b.Headers {
		if h.Name == name {
			return h.Value, true
		}
	}
	return "", false
}

// Encrypted reports whether the headers say the data is encrypted (RFC 1421
// 4.6.1.1). The DEK-Info header then names the cipher.
func (b *PEMBlock) Encrypted() bool {
	v, _ := b.Header("Proc-Type")
	return strings.ReplaceAll(v, " ", "") == "4,ENCRYPTED"
}

// DefaultMaxPEMSize is the most data one block may decode to when
// [PEMOptions.MaxSize] is zero.
const DefaultMaxPEMSize = 64 << 20

// PEMOptions controls reading. The zero value parses strictly, as the
// stricttextualmsg of RFC 7468 3: lines of 64 characters but for the last, no
// space and no headers. A missing line end after the END line is accepted.
type PEMOptions struct {
	// Lax takes lines of any length, space around them, blank lines and the
	// headers of RFC 1421.
	Lax bool
	// MaxSize is the most data one block may decode to. Zero means
	// DefaultMaxPEMSize.
	MaxSize int
}

// DecodePEM reads the first block of data strictly. See [PEMOptions.Decode].
func DecodePEM(data []byte) (*PEMBlock, []byte, error) { return PEMOptions{}.Decode(data) }

var (
	pemBegin = []byte("-----BEGIN ")
	pemEnd   = []byte("-----END ")
	pemEdge  = []byte("-----")
)

// cutLine splits off the first line, ended by CRLF, LF or CR.
func cutLine(data []byte) (line, rest []byte) {
	i := 0
	for i < len(data) && data[i] != '\n' && data[i] != '\r' {
		i++
	}
	if i == len(data) {
		return data, nil
	}
	n := i + 1
	if data[i] == '\r' && n < len(data) && data[n] == '\n' {
		n++
	}
	return data[:i], data[n:]
}

// validLabel checks the label rule of RFC 7468 3: printing characters, with
// single spaces or hyphens between them.
func validLabel(s string) bool {
	sep := true
	for i := range len(s) {
		c := s[i]
		if c < 0x20 || c > 0x7e {
			return false
		}
		is := c == ' ' || c == '-'
		if is && sep {
			return false
		}
		sep = is
	}
	return s == "" || !sep
}

// boundary returns the label of a BEGIN or END line.
func boundary(line, prefix []byte) (string, bool) {
	s, ok := bytes.CutPrefix(line, prefix)
	if !ok {
		return "", false
	}
	s, ok = bytes.CutSuffix(s, pemEdge)
	if !ok || !validLabel(string(s)) {
		return "", false
	}
	return string(s), true
}

// Decode reads the first block of data and returns it with what follows its END
// line. Text before the BEGIN line is skipped (RFC 7468 2). A block that begins
// and cannot be read is an error, never passed over.
//
// Decoding takes time that depends on the data, which matters where the block
// holds a private key and the timing can be watched.
func (o PEMOptions) Decode(data []byte) (*PEMBlock, []byte, error) {
	maxSize := o.MaxSize
	if maxSize <= 0 {
		maxSize = DefaultMaxPEMSize
	}
	number := 0
	fail := func(r PEMReason) (*PEMBlock, []byte, error) { return nil, nil, &PEMError{Reason: r, Line: number} }
	var line []byte
	rest := data
	for {
		if len(rest) == 0 {
			number = 0
			return fail(PEMNoBlock)
		}
		line, rest = cutLine(rest)
		number++
		if bytes.HasPrefix(line, pemBegin) {
			break
		}
	}
	if o.Lax {
		line = bytes.TrimRight(line, " \t")
	}
	label, ok := boundary(line, pemBegin)
	if !ok {
		return fail(PEMLabel)
	}
	b := &PEMBlock{Label: label}

	var body []byte
	headers, first, short, blank := false, true, false, false
	headerSize := 0
	for {
		if len(rest) == 0 {
			return fail(PEMMissingEnd)
		}
		line, rest = cutLine(rest)
		number++
		if bytes.HasPrefix(line, pemEdge) {
			break
		}
		for _, c := range line {
			if c != '\t' && (c < 0x20 || c > 0x7e) {
				return fail(PEMText)
			}
		}
		if first && bytes.IndexByte(line, ':') >= 0 {
			if !o.Lax {
				return fail(PEMHeaders)
			}
			headers = true
		}
		first = false
		if headers {
			if headerSize += len(line); headerSize > maxPEMHeaderSize {
				return fail(PEMBadHeader)
			}
			switch trimmed := strings.Trim(string(line), " \t"); {
			case trimmed == "":
				headers = false
			case len(b.Headers) > 0 && (line[0] == ' ' || line[0] == '\t'):
				// A folded line continues the header before it (RFC 1421 4.6).
				h := &b.Headers[len(b.Headers)-1]
				h.Value += trimmed
			default:
				name, value, found := strings.Cut(trimmed, ":")
				if !found || name == "" || strings.ContainsAny(name, " \t") ||
					len(b.Headers) == maxPEMHeaders {
					return fail(PEMBadHeader)
				}
				b.Headers = append(b.Headers, PEMHeader{name, strings.TrimLeft(value, " \t")})
			}
			continue
		}
		if o.Lax {
			for _, c := range line {
				if c != ' ' && c != '\t' {
					body = append(body, c)
				}
			}
		} else {
			// Every line but the last holds exactly 64 characters.
			if short || len(line) == 0 || len(line) > 64 || bytes.ContainsAny(line, " \t") {
				blank = true
			}
			short = len(line) < 64
			body = append(body, line...)
		}
		if len(body)/4*3 > maxSize+2 {
			return nil, nil, &LimitError{Limit: LimitSize}
		}
	}
	if o.Lax {
		line = bytes.TrimRight(line, " \t")
	}
	end, ok := boundary(line, pemEnd)
	switch {
	case !ok:
		return fail(PEMMissingEnd)
	case end != label:
		return fail(PEMLabelMismatch)
	case headers:
		return fail(PEMBadHeader)
	case blank || !o.Lax && len(body) == 0:
		return fail(PEMLayout)
	}
	out := make([]byte, base64.StdEncoding.DecodedLen(len(body)))
	n, err := base64.StdEncoding.Strict().Decode(out, body)
	if err != nil {
		return fail(PEMBase64)
	}
	if n > maxSize {
		return nil, nil, &LimitError{Limit: LimitSize}
	}
	b.Data = out[:n]
	return b, rest, nil
}

// Bounds on the headers of one block, which also keep folding them linear
// enough.
const (
	maxPEMHeaders    = 64
	maxPEMHeaderSize = 16 << 10 // of all header lines together
)

// EncodePEM writes a block with lines of 64 characters, ended by LF. Headers,
// if any, are written in the order given.
func EncodePEM(b *PEMBlock) ([]byte, error) {
	if !validLabel(b.Label) {
		return nil, &PEMError{Reason: PEMLabel}
	}
	out := append(append(append([]byte(nil), pemBegin...), b.Label...), "-----\n"...)
	printable := func(s string) bool {
		for _, r := range s {
			if !isVisible(r) {
				return false
			}
		}
		return true
	}
	for _, h := range b.Headers {
		if h.Name == "" || strings.ContainsAny(h.Name, ": ") || !printable(h.Name) || !printable(h.Value) {
			return nil, &PEMError{Reason: PEMBadHeader}
		}
		out = append(out, h.Name+": "+h.Value+"\n"...)
	}
	if len(b.Headers) > 0 {
		out = append(out, '\n')
	}
	for data := b.Data; len(data) > 0; {
		n := min(len(data), 48)
		out = append(base64.StdEncoding.AppendEncode(out, data[:n]), '\n')
		data = data[n:]
	}
	return append(append(append(out, pemEnd...), b.Label...), "-----\n"...), nil
}
