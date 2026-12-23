// Package sshglob matches the patterns of OpenSSH (ssh_config(5), PATTERNS).
package sshglob

// Match reports whether s matches pattern, in which * is any run of bytes and
// ? any one. It backtracks to the last * only, so the work is at most the
// product of the lengths.
func Match(pattern, s string) bool {
	p, i, star, mark := 0, 0, -1, 0
	for i < len(s) {
		switch {
		case p < len(pattern) && pattern[p] == '*':
			star, mark = p, i
			p++
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == s[i]):
			p++
			i++
		case star >= 0:
			mark++
			p, i = star+1, mark
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}
