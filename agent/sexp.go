package agent

// Canonical S-expressions (Rivest), as libgcrypt exchanges keys and values:
// lists in parentheses and atoms written as their length, a colon and the
// octets.

const (
	maxDepth = 8
	maxNodes = 64
)

type sexp struct {
	atom []byte
	list []*sexp // nil for an atom
}

// parseSexp reads one list that makes up all of b, without recursion.
func parseSexp(b []byte) (*sexp, error) {
	var stack []*sexp
	nodes := 0
	for i := 0; i < len(b); {
		var n *sexp
		switch c := b[i]; {
		case c == '(':
			if len(stack) >= maxDepth {
				return nil, fail(Protocol)
			}
			n = &sexp{list: []*sexp{}}
			i++
		case c == ')':
			if len(stack) == 0 {
				return nil, fail(Protocol)
			}
			i++
			if len(stack) == 1 {
				if i != len(b) {
					return nil, fail(Protocol)
				}
				return stack[0], nil
			}
			stack = stack[:len(stack)-1]
			continue
		case c >= '0' && c <= '9':
			size := 0
			for ; i < len(b) && b[i] >= '0' && b[i] <= '9'; i++ {
				if size = size*10 + int(b[i]-'0'); size > len(b) {
					return nil, fail(Protocol)
				}
			}
			if i >= len(b) || b[i] != ':' || size > len(b)-i-1 || len(stack) == 0 {
				return nil, fail(Protocol)
			}
			n = &sexp{atom: b[i+1 : i+1+size]}
			i += 1 + size
		default:
			return nil, fail(Protocol)
		}
		if nodes++; nodes > maxNodes {
			return nil, fail(Protocol)
		}
		if len(stack) > 0 {
			top := stack[len(stack)-1]
			top.list = append(top.list, n)
		} else if n.list == nil {
			return nil, fail(Protocol)
		}
		if n.list != nil {
			stack = append(stack, n)
		}
	}
	return nil, fail(Protocol)
}

// name is the first atom of a list.
func (s *sexp) name() string {
	if s != nil && len(s.list) > 0 && s.list[0].list == nil {
		return string(s.list[0].atom)
	}
	return ""
}

// child returns the list of the given name inside s.
func (s *sexp) child(name string) *sexp {
	if s != nil {
		for _, c := range s.list {
			if c.name() == name {
				return c
			}
		}
	}
	return nil
}

// value returns the atom of (name atom) inside s.
func (s *sexp) value(name string) ([]byte, bool) {
	c := s.child(name)
	if c == nil || len(c.list) != 2 || c.list[1].list != nil {
		return nil, false
	}
	return c.list[1].atom, true
}

func atom(dst, b []byte) []byte {
	var digits [20]byte
	i := len(digits)
	for n := len(b); ; n /= 10 {
		i--
		digits[i] = byte('0' + n%10)
		if n < 10 {
			break
		}
	}
	dst = append(append(dst, digits[i:]...), ':')
	return append(dst, b...)
}
