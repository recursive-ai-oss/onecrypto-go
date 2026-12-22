package age

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"io"
	"strings"

	"recursiveai.org/go/onecrypto/internal/errs"
)

const (
	versionLine  = "age-encryption.org/v1"
	versionStart = "age-encryption.org/"
	bodyColumns  = 64
	macLineStart = "---"
	// Bounds on a header, which is read into memory before anything in it can
	// be checked. The largest native stanza is under 2 KiB.
	maxHeaderSize = 2 << 20
	maxStanzas    = 1024
	bufferSize    = 4096
)

var b64 = base64.RawStdEncoding.Strict()

// decodeBase64 is strict: no padding, no line breaks and only the canonical
// encoding.
func decodeBase64(s string) ([]byte, bool) {
	if strings.ContainsAny(s, "\r\n") {
		return nil, false
	}
	v, err := b64.DecodeString(s)
	return v, err == nil
}

type header struct {
	stanzas []*Stanza
	// signed is what the MAC covers, as it stood in the file.
	signed, mac []byte
}

type headerReader struct {
	r   *bufio.Reader
	raw []byte
}

// line returns the next line without its line feed.
func (h *headerReader) line() (string, error) {
	start := len(h.raw)
	for {
		part, err := h.r.ReadSlice('\n')
		if len(h.raw)+len(part) > maxHeaderSize {
			return "", errs.New(errs.ErrLimit, "age: header too large")
		}
		h.raw = append(h.raw, part...)
		switch err {
		case nil:
			return string(h.raw[start : len(h.raw)-1]), nil
		case bufio.ErrBufferFull:
		default:
			return "", shortRead(err, malformed("header: cut short"))
		}
	}
}

func visible(s string) bool {
	for i := range len(s) {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return s != ""
}

func readHeader(r *bufio.Reader) (*header, error) {
	hr := &headerReader{r: r}
	first, err := hr.line()
	if err != nil {
		return nil, err
	}
	if first != versionLine {
		if v, ok := strings.CutPrefix(first, versionStart); ok && visible(v) {
			return nil, errs.New(errs.ErrUnsupported, "age: unknown format version")
		}
		return nil, malformed("header: not an age file")
	}
	h := &header{}
	for {
		start := len(hr.raw)
		line, err := hr.line()
		if err != nil {
			return nil, err
		}
		if mac, ok := strings.CutPrefix(line, macLineStart+" "); ok {
			v, ok := decodeBase64(mac)
			if !ok || len(v) != 32 || len(h.stanzas) == 0 {
				return nil, malformed("header: MAC line")
			}
			h.signed, h.mac = hr.raw[:start+len(macLineStart)], v
			return h, nil
		}
		args, ok := strings.CutPrefix(line, "-> ")
		if !ok {
			return nil, malformed("header: stanza expected")
		}
		if len(h.stanzas) >= maxStanzas {
			return nil, errs.New(errs.ErrLimit, "age: too many recipient stanzas")
		}
		fields := strings.Split(args, " ")
		for _, f := range fields {
			if !visible(f) {
				return nil, malformed("header: stanza argument")
			}
		}
		var body strings.Builder
		for {
			part, err := hr.line()
			if err != nil {
				return nil, err
			}
			if len(part) > bodyColumns {
				return nil, malformed("header: stanza body line too long")
			}
			body.WriteString(part)
			if len(part) < bodyColumns {
				break
			}
		}
		v, ok := decodeBase64(body.String())
		if !ok {
			return nil, malformed("header: stanza body")
		}
		h.stanzas = append(h.stanzas, &Stanza{Type: fields[0], Args: fields[1:], Body: v})
	}
}

// marshalHeader returns the header up to and including the mark of the MAC
// line.
func marshalHeader(stanzas []*Stanza) ([]byte, error) {
	if len(stanzas) == 0 || len(stanzas) > maxStanzas {
		return nil, errs.New(errs.ErrLimit, "age: no stanza, or too many")
	}
	out := []byte(versionLine + "\n")
	for _, s := range stanzas {
		if s == nil || !visible(s.Type) {
			return nil, malformed("stanza type")
		}
		out = append(append(out, "-> "...), s.Type...)
		for _, a := range s.Args {
			if !visible(a) {
				return nil, malformed("stanza argument")
			}
			out = append(append(out, ' '), a...)
		}
		out = append(out, '\n')
		body := b64.EncodeToString(s.Body)
		for len(body) >= bodyColumns {
			out = append(append(out, body[:bodyColumns]...), '\n')
			body = body[bodyColumns:]
		}
		out = append(append(out, body...), '\n')
		if len(out) > maxHeaderSize {
			return nil, errs.New(errs.ErrLimit, "age: header too large")
		}
	}
	return append(out, macLineStart...), nil
}

func appendMAC(signed, fileKey []byte) ([]byte, error) {
	sum, err := headerMAC(signed, fileKey)
	if err != nil {
		return nil, err
	}
	mac := b64.EncodeToString(sum)
	return append(append(append(signed, ' '), mac...), '\n'), nil
}

// open returns a reader of the binary file, taking off the armor if there is
// any.
func open(src io.Reader) (*bufio.Reader, error) {
	br := bufio.NewReaderSize(src, bufferSize)
	start, err := br.Peek(len(versionStart))
	if err != nil && err != io.EOF {
		return nil, err
	}
	if bytes.Equal(start, []byte(versionStart)) {
		return br, nil
	}
	a, err := newArmorReader(br)
	if err != nil {
		return nil, err
	}
	return bufio.NewReaderSize(a, bufferSize), nil
}
