package sshglob

import "testing"

func TestMatch(t *testing.T) {
	for _, c := range []struct {
		pattern, s string
		want       bool
	}{
		{"*", "", true}, {"a*b*c", "aXbYbZc", true}, {"a*b", "ab", true}, {"a?c", "abc", true},
		{"a?c", "ac", false}, {"*@x", "a@y", false}, {"A", "a", false},
	} {
		if Match(c.pattern, c.s) != c.want {
			t.Error(c)
		}
	}
}
