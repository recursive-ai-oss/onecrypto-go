package gnupg

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"strings"
	"unicode/utf8"
)

// Regexp is a regular expression of a trust signature, in the syntax of RFC
// 9580 8, which is Henry Spencer's: branches, the repetitions * + ?, groups,
// ".", "^", "$", bracketed ranges, and "\" before a literal character. Matching
// takes time linear in the text for a given expression.
type Regexp struct {
	re *regexp.Regexp
	// size is the number of instructions of the compiled expression.
	size int
}

// MatchString reports whether the expression matches anywhere in s.
func (r *Regexp) MatchString(s string) bool { return r.re.MatchString(s) }

// CompileRegexp compiles an expression of at most maxLength octets (zero means
// 1024). The error matches onecrypto.ErrFormat or onecrypto.ErrLimit.
func CompileRegexp(pattern string, maxLength int) (*Regexp, error) {
	if maxLength <= 0 {
		maxLength = 1024
	}
	if len(pattern) > maxLength {
		return nil, limited("regular expression length")
	}
	bad := malformed("regular expression")
	if !utf8.ValidString(pattern) {
		return nil, bad
	}
	var out strings.Builder
	out.WriteString("(?s)")
	depth := 0
	repeatable := false // whether * + ? may follow
	r := []rune(pattern)
	literal := func(c rune) { fmt.Fprintf(&out, `\x{%x}`, c) }
	for i := 0; i < len(r); i++ {
		switch c := r[i]; c {
		case '*', '+', '?':
			if !repeatable {
				return nil, bad
			}
			out.WriteRune(c)
			repeatable = false
		case '(':
			depth++
			out.WriteString("(?:")
			repeatable = false
		case ')':
			if depth == 0 {
				return nil, bad
			}
			depth--
			out.WriteByte(')')
			repeatable = true
		case '|', '^', '$':
			out.WriteRune(c)
			repeatable = false
		case '.':
			out.WriteByte('.')
			repeatable = true
		case '\\':
			if i++; i >= len(r) {
				return nil, bad
			}
			literal(r[i])
			repeatable = true
		case '[':
			out.WriteByte('[')
			i++
			if i < len(r) && r[i] == '^' {
				out.WriteByte('^')
				i++
			}
			// A "]" first is a member, as is a "-" first or last.
			for first := true; ; first = false {
				if i >= len(r) {
					return nil, bad
				}
				if r[i] == ']' && !first {
					break
				}
				literal(r[i])
				if i+2 < len(r) && r[i+1] == '-' && r[i+2] != ']' {
					if r[i+2] < r[i] {
						return nil, bad
					}
					out.WriteByte('-')
					literal(r[i+2])
					i += 2
				}
				i++
			}
			out.WriteByte(']')
			repeatable = true
		default:
			literal(c)
			repeatable = true
		}
	}
	if depth != 0 {
		return nil, bad
	}
	re, err := regexp.Compile(out.String())
	if err != nil {
		// Too large or too deeply nested.
		return nil, limited("regular expression size")
	}
	parsed, err := syntax.Parse(out.String(), syntax.Perl)
	if err != nil {
		return nil, limited("regular expression size")
	}
	program, err := syntax.Compile(parsed.Simplify())
	if err != nil {
		return nil, limited("regular expression size")
	}
	return &Regexp{re, len(program.Inst)}, nil
}
