package pdf

// A small reader of PDF tokens (ISO 32000-2 section 7.2), used for one thing:
// to find where in the file the Contents string of a signature dictionary
// stands, so that the gap of a ByteRange can be held against it. A signature is
// judged by what a parser reads, and the gap must be that very string: anything
// else lets unsigned bytes pass for signed ones.

import (
	"bytes"
	"encoding/hex"
	"strconv"
)

type scanner struct {
	b []byte
	p int
}

func isSpace(c byte) bool {
	switch c {
	case 0, 9, 10, 12, 13, 32:
		return true
	}
	return false
}

func isDelimiter(c byte) bool {
	switch c {
	case '(', ')', '<', '>', '[', ']', '{', '}', '/', '%':
		return true
	}
	return false
}

func (s *scanner) skipSpace() {
	for s.p < len(s.b) {
		switch {
		case isSpace(s.b[s.p]):
			s.p++
		case s.b[s.p] == '%':
			for s.p < len(s.b) && s.b[s.p] != '\n' && s.b[s.p] != '\r' {
				s.p++
			}
		default:
			return
		}
	}
}

// word reads a run of regular characters.
func (s *scanner) word() []byte {
	start := s.p
	for s.p < len(s.b) && !isSpace(s.b[s.p]) && !isDelimiter(s.b[s.p]) {
		s.p++
	}
	return s.b[start:s.p]
}

func (s *scanner) has(prefix string) bool { return bytes.HasPrefix(s.b[s.p:], []byte(prefix)) }

// name reads a name after its "/", with "#xx" decoded (section 7.3.5).
func (s *scanner) name() string {
	s.p++
	raw := s.word()
	out := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		if raw[i] == '#' && i+2 < len(raw) {
			if v, err := hex.DecodeString(string(raw[i+1 : i+3])); err == nil {
				out = append(out, v[0])
				i += 2
				continue
			}
		}
		out = append(out, raw[i])
	}
	return string(out)
}

// skipString moves past a literal or hexadecimal string.
func (s *scanner) skipString() bool {
	if s.b[s.p] == '<' {
		end := bytes.IndexByte(s.b[s.p:], '>')
		if end < 0 {
			return false
		}
		s.p += end + 1
		return true
	}
	depth := 0
	for ; s.p < len(s.b); s.p++ {
		switch s.b[s.p] {
		case '\\':
			s.p++
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				s.p++
				return true
			}
		}
	}
	return false
}

// skipValue moves past one value: a name, a string, an array, a dictionary, a
// number, a keyword or a reference. It does not recurse.
func (s *scanner) skipValue() bool {
	depth := 0
	for {
		s.skipSpace()
		if s.p >= len(s.b) {
			return false
		}
		switch c := s.b[s.p]; {
		case s.has("<<"):
			s.p += 2
			depth++
			continue
		case s.has(">>"):
			if depth == 0 {
				return false
			}
			s.p += 2
			depth--
		case c == '[':
			s.p++
			depth++
			continue
		case c == ']':
			if depth == 0 {
				return false
			}
			s.p++
			depth--
		case c == '(' || c == '<':
			if !s.skipString() {
				return false
			}
		case c == '/':
			s.name()
		case isDelimiter(c):
			return false
		default:
			s.word()
			if depth == 0 {
				// The rest of "n g R".
				save := s.p
				s.skipSpace()
				if isNumber(s.word()) {
					s.skipSpace()
					if string(s.word()) == "R" {
						return true
					}
				}
				s.p = save
			}
		}
		if depth == 0 {
			return true
		}
	}
}

func isNumber(w []byte) bool {
	if len(w) == 0 {
		return false
	}
	for _, c := range w {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// objectDict moves to the dictionary of the indirect object that starts at
// offset, which must be object number.
func (s *scanner) objectDict(offset, number int) bool {
	if offset < 0 || offset >= len(s.b) {
		return false
	}
	s.p = offset
	for i := range 3 {
		s.skipSpace()
		w := s.word()
		if i == 0 && string(w) != strconv.Itoa(number) || i == 1 && !isNumber(w) || i == 2 && string(w) != "obj" {
			return false
		}
	}
	s.skipSpace()
	return s.has("<<")
}

// entry, at the "<<" of a dictionary, returns where the value of key starts and
// ends. The key must appear exactly once: readers disagree about which of two
// wins.
func (s *scanner) entry(key string) (start, end int, ok bool) {
	if !s.has("<<") {
		return 0, 0, false
	}
	s.p += 2
	found := 0
	for {
		s.skipSpace()
		if s.has(">>") {
			return start, end, found == 1
		}
		if s.p >= len(s.b) || s.b[s.p] != '/' {
			return 0, 0, false
		}
		name := s.name()
		s.skipSpace()
		from := s.p
		if !s.skipValue() {
			return 0, 0, false
		}
		if name == key {
			start, end, found = from, s.p, found+1
		}
	}
}

// hexString reads "<hex>" exactly, with white space allowed between the digits.
func hexString(b []byte) ([]byte, bool) {
	if len(b) < 2 || b[0] != '<' || b[len(b)-1] != '>' {
		return nil, false
	}
	in := b[1 : len(b)-1]
	clean := make([]byte, 0, len(in)+1)
	for _, c := range in {
		if !isSpace(c) {
			clean = append(clean, c)
		}
	}
	if len(clean)%2 == 1 {
		clean = append(clean, '0')
	}
	out := make([]byte, len(clean)/2)
	if _, err := hex.Decode(out, clean); err != nil {
		return nil, false
	}
	return out, true
}
