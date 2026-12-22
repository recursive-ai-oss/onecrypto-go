package gnupg

import (
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"strings"
)

// An S-expression (RFC 9804) holds a private key. A node is an atom, or a list
// when atom is nil.
type sexp struct {
	atom []byte
	list []*sexp
}

const maxSexpNodes = 1 << 16

// is reports whether the node is a list that starts with the atom name.
func (s *sexp) is(name string) bool {
	return s != nil && s.atom == nil && len(s.list) > 0 && s.list[0].atom != nil && string(s.list[0].atom) == name
}

// find returns the first element that is a list named name.
func (s *sexp) find(name string) *sexp {
	for _, e := range s.list {
		if e.is(name) {
			return e
		}
	}
	return nil
}

// value returns the atom of the element (name atom).
func (s *sexp) value(name string) []byte {
	if e := s.find(name); e != nil && len(e.list) == 2 {
		return e.list[1].atom
	}
	return nil
}

// appendCanonical writes the canonical form. It does not recurse deeper than
// the parser accepted.
func (s *sexp) appendCanonical(dst []byte) []byte {
	if s.atom != nil {
		dst = strconv.AppendInt(dst, int64(len(s.atom)), 10)
		return append(append(dst, ':'), s.atom...)
	}
	dst = append(dst, '(')
	for _, e := range s.list {
		dst = e.appendCanonical(dst)
	}
	return append(dst, ')')
}

// parseSexp reads one S-expression, in canonical or advanced form, and returns
// what follows it.
func parseSexp(b []byte, maxDepth int) (*sexp, []byte, error) {
	bad := malformed("S-expression")
	var stack []*sexp
	nodes := 0
	for {
		for len(b) > 0 && (b[0] == ' ' || b[0] == '\t' || b[0] == '\r' || b[0] == '\n') {
			b = b[1:]
		}
		if len(b) == 0 {
			return nil, nil, bad
		}
		if nodes++; nodes > maxSexpNodes {
			return nil, nil, limited("S-expression size")
		}
		var done *sexp
		switch {
		case b[0] == '(':
			if len(stack) >= maxDepth {
				return nil, nil, limited("S-expression depth")
			}
			stack = append(stack, &sexp{})
			b = b[1:]
			continue
		case b[0] == ')':
			if len(stack) == 0 {
				return nil, nil, bad
			}
			done, stack = stack[len(stack)-1], stack[:len(stack)-1]
			b = b[1:]
		default:
			atom, rest, err := parseAtom(b)
			if err != nil {
				return nil, nil, err
			}
			done, b = &sexp{atom: atom}, rest
		}
		if len(stack) == 0 {
			if done.atom != nil {
				return nil, nil, bad
			}
			return done, b, nil
		}
		top := stack[len(stack)-1]
		top.list = append(top.list, done)
	}
}

// parseAtom reads a token, a quoted, hexadecimal or base64 string, or a string
// with a length before it. The atom is never nil.
func parseAtom(b []byte) (atom, rest []byte, err error) {
	bad := malformed("S-expression")
	digits := 0
	for digits < len(b) && b[digits] >= '0' && b[digits] <= '9' {
		digits++
	}
	want := -1
	if digits > 0 {
		if digits > 8 || digits == len(b) {
			return nil, nil, bad
		}
		want, _ = strconv.Atoi(string(b[:digits]))
		b = b[digits:]
		if b[0] == ':' {
			b = b[1:]
			if want > len(b) {
				return nil, nil, bad
			}
			return b[:want:want], b[want:], nil
		}
	}
	switch c := b[0]; {
	case c == '#' || c == '|':
		end := 1
		for end < len(b) && b[end] != c {
			end++
		}
		if end == len(b) {
			return nil, nil, bad
		}
		text := strings.Join(strings.Fields(string(b[1:end])), "")
		if c == '#' {
			atom, err = hex.DecodeString(text)
		} else {
			atom, err = base64.StdEncoding.DecodeString(text)
		}
		if err != nil {
			return nil, nil, bad
		}
		rest = b[end+1:]
	case c == '"':
		atom = []byte{}
		i := 1
		for ; i < len(b) && b[i] != '"'; i++ {
			if b[i] != '\\' {
				atom = append(atom, b[i])
				continue
			}
			if i++; i >= len(b) {
				return nil, nil, bad
			}
			switch e := b[i]; e {
			case 'n':
				atom = append(atom, '\n')
			case 'r':
				atom = append(atom, '\r')
			case 't':
				atom = append(atom, '\t')
			case '"', '\\', '\'':
				atom = append(atom, e)
			case '\n', '\r':
			case 'x':
				if i+2 >= len(b) {
					return nil, nil, bad
				}
				v, err := hex.DecodeString(string(b[i+1 : i+3]))
				if err != nil {
					return nil, nil, bad
				}
				atom, i = append(atom, v...), i+2
			default:
				return nil, nil, bad
			}
		}
		if i >= len(b) {
			return nil, nil, bad
		}
		rest = b[i+1:]
	case want < 0 && tokenChar(c):
		end := 1
		for end < len(b) && (tokenChar(b[end]) || b[end] >= '0' && b[end] <= '9') {
			end++
		}
		return b[:end:end], b[end:], nil
	default:
		return nil, nil, bad
	}
	if atom == nil {
		atom = []byte{}
	}
	if want >= 0 && want != len(atom) {
		return nil, nil, bad
	}
	return atom, rest, nil
}

func tokenChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || strings.IndexByte("-./_:*+=", c) >= 0
}
