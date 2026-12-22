package xmltree

import "strings"

// Canonical XML 1.1 section 2.4 joins xml:base values with a variant of the
// reference resolution of RFC 3986 section 5.2 that keeps relative results
// relative.

type uri struct {
	scheme, authority, path, query string
	hasAuthority, hasQuery         bool
}

func isScheme(s string) bool {
	for i, c := range []byte(s) {
		letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		if !letter && (i == 0 || !(c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.')) {
			return false
		}
	}
	return s != ""
}

func splitURI(s string) (u uri) {
	s, _, _ = strings.Cut(s, "#")
	if scheme, rest, found := strings.Cut(s, ":"); found && isScheme(scheme) {
		u.scheme, s = scheme, rest
	}
	s, u.query, u.hasQuery = strings.Cut(s, "?")
	if rest, found := strings.CutPrefix(s, "//"); found {
		u.hasAuthority = true
		i := strings.IndexByte(rest, '/')
		if i < 0 {
			i = len(rest)
		}
		u.authority, s = rest[:i], rest[i:]
	}
	u.path = s
	return u
}

func (u uri) String() string {
	var b strings.Builder
	if u.scheme != "" {
		b.WriteString(u.scheme + ":")
	}
	if u.hasAuthority {
		b.WriteString("//" + u.authority)
	}
	b.WriteString(u.path)
	if u.hasQuery {
		b.WriteString("?" + u.query)
	}
	return b.String()
}

// removeDots is RFC 3986 section 5.2.4 as modified: leading ".." segments of a
// relative path are kept, repeated slashes become one, and a trailing ".."
// gets a slash.
func removeDots(path string) string {
	rooted := strings.HasPrefix(path, "/")
	var out []string
	slash := false
	for s := range strings.SplitSeq(path, "/") {
		slash = true
		switch s {
		case "", ".":
		case "..":
			switch {
			case len(out) > 0 && out[len(out)-1] != "..":
				out = out[:len(out)-1]
			case !rooted:
				out = append(out, s)
			}
		default:
			out = append(out, s)
			slash = false
		}
	}
	r := strings.Join(out, "/")
	if slash && len(out) > 0 {
		r += "/"
	}
	if rooted {
		r = "/" + r
	}
	return r
}

// joinURI resolves the reference ref against base.
func joinURI(base, ref string) string {
	b, r := splitURI(base), splitURI(ref)
	if b.path == ".." || strings.HasSuffix(b.path, "/..") {
		b.path += "/"
	}
	t := r
	switch {
	case r.scheme != "" || r.hasAuthority:
		if r.scheme == "" {
			t.scheme = b.scheme
		}
		t.path = removeDots(r.path)
	default:
		t = b
		switch {
		case r.path == "":
			if r.hasQuery {
				t.query, t.hasQuery = r.query, true
			}
			return t.String()
		case strings.HasPrefix(r.path, "/"):
			t.path = removeDots(r.path)
		case b.hasAuthority && b.path == "":
			t.path = removeDots("/" + r.path)
		default:
			t.path = removeDots(b.path[:strings.LastIndexByte(b.path, '/')+1] + r.path)
		}
		t.query, t.hasQuery = r.query, r.hasQuery
	}
	return t.String()
}
