package agent

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"strconv"
	"strings"
)

// The Assuan protocol (GnuPG manual, "The Assuan Protocol"): text lines of at
// most 1000 octets, data lines percent-escaped.
const (
	maxLine  = 1002 // the longest line, CR and LF included
	dataLine = 900  // the most of a data line we send, before escaping
)

type assuan struct {
	ctx    context.Context
	c      net.Conn
	r      *bufio.Reader
	close  func()
	budget int // what may still be read
}

type reply struct {
	data   []byte
	status []string
}

func (a *assuan) line() ([]byte, error) {
	line, err := a.r.ReadSlice('\n')
	if err == bufio.ErrBufferFull {
		return nil, fail(Protocol)
	}
	if err != nil {
		return nil, ioFailure(a.ctx, err)
	}
	if a.budget -= len(line); a.budget < 0 {
		return nil, fail(Limit)
	}
	return bytes.TrimRight(line, "\r\n"), nil
}

func (a *assuan) write(b []byte) error {
	if _, err := a.c.Write(b); err != nil {
		return ioFailure(a.ctx, err)
	}
	return nil
}

// escape writes data as D lines. Only %, CR and LF are escaped, so nothing but
// those bytes of secret data decides a branch.
func dataLines(data []byte) []byte {
	var out []byte
	for len(data) > 0 {
		n := min(len(data), dataLine/3)
		out = append(out, 'D', ' ')
		for _, b := range data[:n] {
			switch b {
			case '%', '\r', '\n':
				out = append(out, '%', "0123456789ABCDEF"[b>>4], "0123456789ABCDEF"[b&15])
			default:
				out = append(out, b)
			}
		}
		out = append(out, '\n')
		data = data[n:]
	}
	return out
}

func unescape(dst, src []byte) ([]byte, bool) {
	for i := 0; i < len(src); i++ {
		if src[i] != '%' {
			dst = append(dst, src[i])
			continue
		}
		if i+2 >= len(src) {
			return dst, false
		}
		v, err := strconv.ParseUint(string(src[i+1:i+3]), 16, 8)
		if err != nil {
			return dst, false
		}
		dst = append(dst, byte(v))
		i += 2
	}
	return dst, true
}

// command sends a command and reads up to its OK or ERR. inquiries holds what
// to answer to the agent's INQUIRE lines, by keyword; one that is not there is
// answered with nothing.
func (a *assuan) command(command string, inquiries map[string][]byte) (reply, error) {
	var out reply
	if len(command) > maxLine-2 || strings.ContainsAny(command, "\r\n\x00") {
		return out, fail(Argument)
	}
	if err := a.write([]byte(command + "\n")); err != nil {
		return out, err
	}
	asked := 0
	for {
		line, err := a.line()
		if err != nil {
			return out, err
		}
		word, rest, _ := bytes.Cut(line, []byte{' '})
		switch string(word) {
		case "OK":
			return out, nil
		case "ERR":
			return out, refusal(rest)
		case "D":
			var ok bool
			if out.data, ok = unescape(out.data, rest); !ok {
				return out, fail(Protocol)
			}
		case "S":
			out.status = append(out.status, string(rest))
		case "INQUIRE":
			if asked++; asked > 8 {
				return out, fail(Protocol)
			}
			keyword, _, _ := bytes.Cut(rest, []byte{' '})
			if err := a.write(append(dataLines(inquiries[string(keyword)]), "END\n"...)); err != nil {
				return out, err
			}
		default:
			if len(line) > 0 && line[0] != '#' {
				return out, fail(Protocol)
			}
		}
	}
}

// refusal reads "ERR code description". The low 16 bits of the code are
// libgpg-error's; the description is not repeated.
func refusal(rest []byte) error {
	number, _, _ := bytes.Cut(rest, []byte{' '})
	n, err := strconv.ParseUint(string(number), 10, 32)
	if err != nil {
		return fail(Protocol)
	}
	e := &Error{Reason: Refused, Code: uint32(n) & 0xffff}
	switch e.Code {
	case 11, 87: // BAD_PASSPHRASE, BAD_PIN
		e.Reason = BadPassphrase
	case 99, 198: // CANCELED, FULLY_CANCELED
		e.Reason = Cancelled
	case 9, 17, 27, 0x8000 | 81: // NO_PUBKEY, NO_SECKEY, NOT_FOUND, ENOENT
		e.Reason = KeyNotFound
	}
	return e
}
