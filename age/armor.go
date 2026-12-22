package age

import (
	"bufio"
	"encoding/base64"
	"io"
	"strings"
)

// The armor is the strict PEM encoding of RFC 7468 section 3, with whitespace
// allowed before and after it and LF or CRLF line endings.
const (
	armorBegin = "-----BEGIN AGE ENCRYPTED FILE-----"
	armorEnd   = "-----END AGE ENCRYPTED FILE-----"
	armorLine  = 64
	// The most whitespace accepted around the armor.
	maxArmorSpace = 4096
)

var pemBase64 = base64.StdEncoding.Strict()

type armorWriter struct {
	dst     io.Writer
	pending []byte
	begun   bool
}

const armorBytes = armorLine / 4 * 3

func (a *armorWriter) Write(p []byte) (int, error) {
	a.pending = append(a.pending, p...)
	var out []byte
	if !a.begun {
		out = append(out, armorBegin+"\n"...)
		a.begun = true
	}
	for len(a.pending) >= armorBytes {
		out = append(pemBase64.AppendEncode(out, a.pending[:armorBytes]), '\n')
		a.pending = a.pending[armorBytes:]
	}
	a.pending = append([]byte(nil), a.pending...)
	if _, err := a.dst.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (a *armorWriter) Close() error {
	var out []byte
	if len(a.pending) > 0 {
		out = append(pemBase64.AppendEncode(out, a.pending), '\n')
	}
	_, err := a.dst.Write(append(out, armorEnd+"\n"...))
	return err
}

type armorReader struct {
	src     *bufio.Reader
	buf     []byte
	decoded [armorBytes]byte
	// short is set by a line that must be the last.
	short bool
	err   error
}

func space(c byte) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }

func newArmorReader(src *bufio.Reader) (*armorReader, error) {
	for n := 0; ; n++ {
		c, err := src.ReadByte()
		if err != nil {
			return nil, shortRead(err, malformed("file: not an age file"))
		}
		if !space(c) {
			if err := src.UnreadByte(); err != nil {
				return nil, err
			}
			break
		}
		if n >= maxArmorSpace {
			return nil, malformed("armor: too much whitespace")
		}
	}
	a := &armorReader{src: src}
	line, err := a.line()
	if err != nil {
		return nil, err
	}
	if line != armorBegin {
		return nil, malformed("file: not an age file")
	}
	return a, nil
}

// line returns the next line without its ending. The last line of the input
// may have none.
func (a *armorReader) line() (string, error) {
	part, err := a.src.ReadSlice('\n')
	switch {
	case err == bufio.ErrBufferFull:
		return "", malformed("armor: line too long")
	case err != nil && err != io.EOF:
		return "", err
	case len(part) == 0:
		return "", malformed("armor: cut short")
	}
	s := strings.TrimSuffix(string(part), "\n")
	return strings.TrimSuffix(s, "\r"), nil
}

// end checks that only whitespace follows the armor.
func (a *armorReader) end() error {
	for n := 0; ; n++ {
		c, err := a.src.ReadByte()
		if err != nil {
			return err
		}
		if !space(c) || n >= maxArmorSpace {
			return malformed("armor: data after the end")
		}
	}
}

func (a *armorReader) next() error {
	line, err := a.line()
	if err != nil {
		return err
	}
	if line == armorEnd {
		return a.end()
	}
	if a.short || line == "" || len(line) > armorLine || len(line)%4 != 0 || strings.ContainsAny(line, "\r\n") {
		return malformed("armor: line")
	}
	n, err := pemBase64.Decode(a.decoded[:], []byte(line))
	if err != nil {
		return malformed("armor: base64")
	}
	a.short = len(line) < armorLine || line[len(line)-1] == '='
	a.buf = a.decoded[:n]
	return nil
}

func (a *armorReader) Read(p []byte) (int, error) {
	for len(a.buf) == 0 {
		if a.err != nil {
			return 0, a.err
		}
		a.err = a.next()
	}
	n := copy(p, a.buf)
	a.buf = a.buf[n:]
	return n, nil
}
