package validate

import (
	"bytes"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/pkix"
)

// Name constraints (RFC 5280 4.2.1.10, 6.1.3 (b) and (c)).

// subjectNames returns every name of the certificate that constraints apply to.
func subjectNames(n *node, target bool) []pkix.GeneralName {
	c, info := n.cert, n.read()
	var out []pkix.GeneralName
	if len(c.Subject.RDNs) > 0 {
		out = append(out, pkix.GeneralName{Kind: pkix.DirectoryName, Directory: c.Subject})
	}
	out = append(out, info.san...)
	// RFC 5280 4.2.1.10: an address in the subject is constrained as a
	// mailbox.
	for _, r := range c.Subject.RDNs {
		for _, at := range r {
			if at.Type.Equal(oidEmailAddress) {
				s, err := at.Text()
				if err != nil {
					s = ""
				}
				out = append(out, pkix.GeneralName{Kind: pkix.RFC822Name, Text: s})
			}
		}
	}
	// Without a subject alternative name some software takes the common name
	// for the host, so a server's common name that reads as one is held to the
	// constraints.
	if _, has := c.Extension(oidSubjectAltName); target && !has {
		for _, cn := range commonNames(c.Subject) {
			if ip, err := netip.ParseAddr(cn); err == nil {
				out = append(out, pkix.GeneralName{Kind: pkix.IPAddress, IP: ip.AsSlice()})
			} else if strings.Contains(cn, ".") && validDNSName(strings.TrimSuffix(cn, ".")) {
				out = append(out, pkix.GeneralName{Kind: pkix.DNSName, Text: cn})
			}
		}
	}
	// RFC 8398 6: an internationalised mailbox is constrained like any other.
	for i, g := range out {
		if g.Kind == pkix.OtherName && g.OID.Equal(oidSmtpUTF8) {
			s := ""
			if e, err := (der.Options{MaxDepth: 4}).Decode(g.Value); err == nil {
				if e.IsContext(0) {
					e, err = e.Explicit()
				}
				if err == nil {
					s, _ = e.Text()
				}
			}
			out[i] = pkix.GeneralName{Kind: pkix.RFC822Name, Text: s}
		}
	}
	return out
}

// checkNames holds the names of one certificate to every set of constraints
// above it.
func checkNames(a *attempt, p int, n *node, constraints []*pkix.NameConstraints, budget *int) {
	const ref = "RFC 5280 6.1.3 (b)"
	info := n.read()
	fail := func(why string) { a.fail(RuleNameConstraints, p, ref, why) }
	if slices.ContainsFunc(info.broken, oidSubjectAltName.Equal) {
		fail("the subject alternative name cannot be read, so it cannot be held to the constraints")
	}
	names := subjectNames(n, p == 0)
	for _, nc := range constraints {
		for _, t := range slices.Concat(nc.Permitted, nc.Excluded) {
			if t.Minimum != 0 || t.Maximum != nil {
				fail("a subtree with minimum or maximum cannot be evaluated")
				return
			}
			if t.Base.Kind == pkix.IPAddress && !validSubnet(t.Base.IP) {
				fail("an iPAddress constraint is not an address and a mask")
				return
			}
		}
		for _, g := range names {
			*budget -= len(nc.Permitted) + len(nc.Excluded) + 1
			if *budget < 0 {
				fail("too many name comparisons")
				a.add(RuleLimit, Undecided, p, ref, "too many name comparisons")
				return
			}
			constrained, permitted := false, false
			for _, t := range nc.Permitted {
				if !sameForm(g, t.Base) {
					continue
				}
				constrained = true
				ok, evaluated := within(g, t.Base, false)
				if !evaluated {
					fail("a name cannot be evaluated against the constraints")
				}
				permitted = permitted || ok
			}
			if constrained && !permitted {
				fail("a name is outside the permitted subtrees")
			}
			for _, t := range nc.Excluded {
				if !sameForm(g, t.Base) {
					continue
				}
				in, evaluated := within(g, t.Base, true)
				if !evaluated {
					fail("a name cannot be evaluated against the constraints")
				} else if in {
					fail("a name is in an excluded subtree")
				}
			}
		}
	}
}

// sameForm reports whether a constraint speaks about names like g.
func sameForm(g, base pkix.GeneralName) bool {
	if g.Kind != base.Kind {
		return false
	}
	return g.Kind != pkix.OtherName || g.OID.Equal(base.OID)
}

func validSubnet(b []byte) bool {
	if len(b) != 8 && len(b) != 32 {
		return false
	}
	// RFC 4632: a mask is ones and then zeros.
	zero := false
	for _, m := range b[len(b)/2:] {
		for bit := 7; bit >= 0; bit-- {
			if m>>bit&1 == 0 {
				zero = true
			} else if zero {
				return false
			}
		}
	}
	return true
}

// within reports whether g falls in the subtree of base. evaluated is false
// when that cannot be told. excluded asks whether any name g stands for could
// fall in it, which matters for wildcards.
func within(g, base pkix.GeneralName, excluded bool) (in, evaluated bool) {
	switch g.Kind {
	case pkix.DNSName:
		name := strings.ToLower(strings.TrimSuffix(g.Text, "."))
		if !constrainable(name) {
			return false, false
		}
		c := strings.ToLower(strings.TrimSuffix(base.Text, "."))
		if inDomain(name, c) {
			return true, true
		}
		// "*.example.com" also stands for "host.example.com".
		if rest, wild := strings.CutPrefix(name, "*."); excluded && wild {
			label, parent, ok := strings.Cut(c, ".")
			return ok && label != "" && parent == rest, true
		}
		return false, true
	case pkix.RFC822Name:
		at := strings.LastIndexByte(g.Text, '@')
		if at < 1 || strings.Count(g.Text, "@") != 1 && g.Text[0] != '"' || !constrainable(strings.ToLower(g.Text[at+1:])) {
			return false, false
		}
		local, host := g.Text[:at], strings.ToLower(strings.TrimSuffix(g.Text[at+1:], "."))
		if i := strings.LastIndexByte(base.Text, '@'); i >= 0 {
			// A leading "@" names every mailbox at the host.
			return (i == 0 || local == base.Text[:i]) && host == strings.ToLower(base.Text[i+1:]), true
		}
		return inHost(host, strings.ToLower(base.Text)), true
	case pkix.URIName:
		u, err := url.Parse(g.Text)
		if err != nil || u.Host == "" {
			return false, false
		}
		host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		if _, err := netip.ParseAddr(host); err == nil || !constrainable(host) {
			return false, false
		}
		return inHost(host, strings.ToLower(base.Text)), true
	case pkix.IPAddress:
		if len(g.IP) != 4 && len(g.IP) != 16 {
			return false, false
		}
		if len(base.IP) != 2*len(g.IP) {
			return false, true
		}
		mask := base.IP[len(g.IP):]
		for i := range g.IP {
			if g.IP[i]&mask[i] != base.IP[i]&mask[i] {
				return false, true
			}
		}
		return true, true
	case pkix.DirectoryName:
		n := len(base.Directory.RDNs)
		if n > len(g.Directory.RDNs) {
			return false, true
		}
		return pkix.Name{RDNs: g.Directory.RDNs[:n]}.Match(base.Directory), true
	case pkix.RegisteredID:
		if g.OID.Equal(base.OID) {
			return true, true
		}
		return false, true
	}
	// otherName, x400Address and ediPartyName have no defined subtrees.
	return false, false
}

// constrainable reports whether a host name is plain enough to compare: ASCII,
// no empty label and no space or control character.
func constrainable(s string) bool {
	if s == "" || strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") || strings.Contains(s, "..") {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r >= 0x7f || r == '/' || r == '@' || r == '\\' })
}

// inDomain is the dNSName rule: the name itself or labels added to its left.
// A leading period in the constraint leaves only the latter.
func inDomain(name, c string) bool {
	switch {
	case c == "":
		return true
	case c[0] == '.':
		return strings.HasSuffix(name, c)
	}
	return name == c || strings.HasSuffix(name, "."+c)
}

// inHost is the rule for mailboxes and URIs: a host, or with a leading period
// the hosts below a domain.
func inHost(host, c string) bool {
	switch {
	case c == "":
		return true
	case c[0] == '.':
		return strings.HasSuffix(host, c)
	}
	return host == strings.TrimSuffix(c, ".")
}

// matchHost applies RFC 9525 6: the subject alternative name only; a wildcard
// is the whole left-most label and stands for one label.
func matchHost(san []pkix.GeneralName, name string) bool {
	if ip, err := netip.ParseAddr(name); err == nil {
		return slices.ContainsFunc(san, func(g pkix.GeneralName) bool {
			return g.Kind == pkix.IPAddress && bytes.Equal(g.IP, ip.AsSlice())
		})
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if !constrainable(name) || strings.Contains(name, "*") {
		return false
	}
	_, rest, _ := strings.Cut(name, ".")
	return slices.ContainsFunc(san, func(g pkix.GeneralName) bool {
		if g.Kind != pkix.DNSName {
			return false
		}
		pattern := strings.ToLower(g.Text)
		if base, wild := strings.CutPrefix(pattern, "*."); wild {
			// At least two labels follow the wildcard.
			return base == rest && strings.Contains(base, ".") && !strings.Contains(base, "*")
		}
		return pattern == name
	})
}

// sanHolds reports whether a common name repeats a subject alternative name
// as the Baseline Requirements ask: a domain name character for character, an
// address in the text form of RFC 5952.
func sanHolds(san []pkix.GeneralName, cn string) bool {
	return slices.ContainsFunc(san, func(g pkix.GeneralName) bool {
		switch g.Kind {
		case pkix.DNSName, pkix.RFC822Name:
			return g.Text == cn
		case pkix.IPAddress:
			ip, ok := netip.AddrFromSlice(g.IP)
			return ok && ip.String() == cn
		}
		return false
	})
}
