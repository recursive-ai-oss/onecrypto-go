package sshsig

import (
	"bytes"
	"slices"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/stdpolicy"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/sshkey"
)

// Bounds on an allowed signers file and on the identity matched against it,
// which together bound the work of matching patterns.
const (
	maxAllowedFile = 1 << 20
	maxIdentity    = 256
)

// AllowedSigner is one line of an allowed signers file (ssh-keygen(1), ALLOWED
// SIGNERS).
type AllowedSigner struct {
	// Principals are the patterns of the identities the line is for. A pattern
	// may hold * and ?, and one starting with ! excludes.
	Principals []string
	// Namespaces are the patterns of the namespaces the key may sign for. Nil
	// means any.
	Namespaces []string
	// CertAuthority means that the key signs certificates: the line accepts
	// signatures by keys it has certified, and none by the key itself.
	CertAuthority bool
	// ValidAfter and ValidBefore bound, inclusively, when the line applies.
	// Zero means no bound.
	ValidAfter, ValidBefore time.Time
	Key                     *sshkey.PublicKey
	// Line is the line number in the file, from 1.
	Line int
}

// AllowedSigners is who may sign, in the order of the file.
type AllowedSigners struct {
	Entries []*AllowedSigner
}

var (
	errNotListed  = errs.New(errs.ErrWrongKey, "sshsig: the signing key is not among the allowed signers")
	errNotAllowed = errs.New(errs.ErrPolicy, "sshsig: the signer is not allowed for this identity, namespace and time")
)

// ParseAllowedSigners reads an allowed signers file. Any line that cannot be
// read, an unknown option included, fails the whole file, so that no
// restriction is ever dropped. Times without a trailing Z are local.
func ParseAllowedSigners(data []byte) (*AllowedSigners, error) {
	if len(data) > maxAllowedFile {
		return nil, errs.New(errs.ErrLimit, "sshsig: allowed signers file too large")
	}
	a := &AllowedSigners{}
	number := 0
	for line := range strings.Lines(string(data)) {
		number++
		line = strings.Trim(line, " \t\r\n")
		if line == "" || line[0] == '#' {
			continue
		}
		e, err := parseSigner(line)
		if err != nil {
			return nil, err
		}
		e.Line = number
		a.Entries = append(a.Entries, e)
	}
	return a, nil
}

func parseSigner(line string) (*AllowedSigner, error) {
	var principals, rest string
	if quoted, ok := strings.CutPrefix(line, `"`); ok {
		var closed bool
		if principals, rest, closed = strings.Cut(quoted, `"`); !closed || rest == "" || rest[0] != ' ' && rest[0] != '\t' {
			return nil, malformed("allowed signers: quoted principals")
		}
	} else if i := strings.IndexAny(line, " \t"); i >= 0 {
		principals, rest = line[:i], line[i:]
	}
	if principals == "" {
		return nil, malformed("allowed signers line")
	}
	// What follows the principals is an authorized_keys line.
	key, err := sshkey.ParseAuthorizedKey([]byte(strings.TrimLeft(rest, " \t")))
	if err != nil {
		return nil, errs.Wrap(errs.ErrFormat, "sshsig: allowed signers: key", err)
	}
	e := &AllowedSigner{Principals: strings.Split(principals, ","), Key: key}
	if err := e.options(key.Options); err != nil {
		return nil, err
	}
	return e, nil
}

// options reads the comma-separated options, whose values may be quoted.
func (e *AllowedSigner) options(s string) error {
	seen := map[string]bool{}
	for s != "" {
		end := strings.IndexAny(s, ",=")
		if end < 0 {
			end = len(s)
		}
		name := strings.ToLower(s[:end])
		s = s[end:]
		value, hasValue := strings.CutPrefix(s, "=")
		if hasValue {
			if quoted, ok := strings.CutPrefix(value, `"`); ok {
				var closed bool
				if value, s, closed = strings.Cut(quoted, `"`); !closed {
					return malformed("allowed signers: unterminated quote")
				}
			} else {
				i := strings.IndexByte(value, ',')
				if i < 0 {
					i = len(value)
				}
				value, s = value[:i], value[i:]
			}
		}
		if s != "" {
			var ok bool
			if s, ok = strings.CutPrefix(s, ","); !ok || s == "" {
				return malformed("allowed signers: options")
			}
		}
		if seen[name] || hasValue == (name == "cert-authority") {
			return malformed("allowed signers: option")
		}
		seen[name] = true
		switch name {
		case "cert-authority":
			e.CertAuthority = true
		case "namespaces":
			if value == "" {
				return malformed("allowed signers: namespaces")
			}
			e.Namespaces = strings.Split(value, ",")
		case "valid-after", "valid-before":
			t, ok := parseTime(value)
			if !ok {
				return malformed("allowed signers: time")
			}
			if name == "valid-after" {
				e.ValidAfter = t
			} else {
				e.ValidBefore = t
			}
		default:
			return errs.New(errs.ErrUnsupported, "sshsig: allowed signers: unknown option")
		}
	}
	if !e.ValidAfter.IsZero() && !e.ValidBefore.IsZero() && !e.ValidBefore.After(e.ValidAfter) {
		return malformed("allowed signers: empty validity period")
	}
	return nil
}

// parseTime reads YYYYMMDD or YYYYMMDDHHMM[SS], in UTC with a trailing Z and in
// local time without.
func parseTime(s string) (time.Time, bool) {
	s, utc := strings.CutSuffix(s, "Z")
	zone := time.Local
	if utc {
		zone = time.UTC
	}
	layout := ""
	switch len(s) {
	case 8:
		layout = "20060102"
	case 12:
		layout = "200601021504"
	case 14:
		layout = "20060102150405"
	default:
		return time.Time{}, false
	}
	t, err := time.ParseInLocation(layout, s, zone)
	return t, err == nil
}

// glob matches a pattern of ssh_config(5): * is any run of bytes and ? any one.
// It backtracks to the last * only, so the work is at most the product of the
// lengths.
func glob(pattern, s string) bool {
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

// matchList is true when some pattern matches s and no negated one does.
func matchList(patterns []string, s string) bool {
	found := false
	for _, p := range patterns {
		if n, negated := strings.CutPrefix(p, "!"); negated {
			if glob(n, s) {
				return false
			}
		} else if !found {
			found = glob(p, s)
		}
	}
	return found
}

func (e *AllowedSigner) validAt(t time.Time) bool {
	return (e.ValidAfter.IsZero() || !t.Before(e.ValidAfter)) &&
		(e.ValidBefore.IsZero() || !t.After(e.ValidBefore))
}

// names reports whether the line is about the signer of the signature: its key,
// or for a certificate its authority.
func (e *AllowedSigner) names(s *Signature) bool {
	if s.Certificate != nil {
		return e.CertAuthority && s.Certificate.SignatureKey != nil && bytes.Equal(e.Key.Blob, s.Certificate.SignatureKey.Blob)
	}
	return !e.CertAuthority && bytes.Equal(e.Key.Blob, s.PublicKey.Blob)
}

// certificateValid judges what of a certificate does not depend on a line: its
// signature, type, validity and options. No critical option is understood for
// signatures, so any one refuses it.
func certificateValid(c *sshkey.Certificate, at time.Time, p *policy.Policy) error {
	if p == nil {
		p = stdpolicy.Get()
	}
	if err := p.CheckKey(c.SignatureKey.Key(), policy.UseVerify, at).Err(); err != nil {
		return err
	}
	// PROTOCOL.sshsig and RFC 8332 1: no SHA-1.
	if c.SignatureAlgorithm == sshkey.KeyTypeRSA {
		return unsupported("certificate signature with SHA-1")
	}
	// The standard policy, as Certificate.VerifySignature applies it, but at
	// the reference time.
	if _, err := c.VerifySignatureUnder(sshkey.SignatureAlgorithms(), nil, at); err != nil {
		return err
	}
	if c.CertType != sshkey.UserCertificate || !c.ValidAt(at) || len(c.CriticalOptions) != 0 {
		return errNotAllowed
	}
	return nil
}

func (a *AllowedSigners) allow(s *Signature, identity, namespace string, at time.Time, p *policy.Policy) (*AllowedSigner, error) {
	if len(identity) > maxIdentity {
		return nil, errs.New(errs.ErrLimit, "sshsig: identity too long")
	}
	refusal := errNotListed
	for _, e := range a.Entries {
		if !e.names(s) {
			continue
		}
		refusal = errNotAllowed
		if identity == "" || !matchList(e.Principals, identity) || !e.validAt(at) ||
			e.Namespaces != nil && !matchList(e.Namespaces, namespace) {
			continue
		}
		if c := s.Certificate; c != nil {
			// The certificate has to name the identity too, so one that names
			// nobody is not accepted.
			if err := certificateValid(c, at, p); err != nil {
				return nil, err
			}
			if !slices.Contains(c.Principals, identity) {
				continue
			}
		}
		return e, nil
	}
	return nil, refusal
}

// Lookup returns the lines that are about the signer of s and apply at the
// time, in file order: the lines that Verify could accept for some identity. An
// empty namespace does not filter by namespace. A nil policy means
// policy.Standard.
//
// Neither the signature nor, for a signature, the message is checked; only a
// certificate is, when s carries one. To decide about a signature use Verify.
func (a *AllowedSigners) Lookup(s *Signature, namespace string, at time.Time, p *policy.Policy) []*AllowedSigner {
	if s == nil || s.PublicKey == nil || s.Certificate != nil && certificateValid(s.Certificate, at, p) != nil {
		return nil
	}
	var out []*AllowedSigner
	for _, e := range a.Entries {
		if e.names(s) && e.validAt(at) && (namespace == "" || e.Namespaces == nil || matchList(e.Namespaces, namespace)) {
			out = append(out, e)
		}
	}
	return out
}

// LookupKey is Lookup for a public key.
func (a *AllowedSigners) LookupKey(key *sshkey.PublicKey, namespace string, at time.Time) []*AllowedSigner {
	return a.Lookup(&Signature{PublicKey: key}, namespace, at, nil)
}
