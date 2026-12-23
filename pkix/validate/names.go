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

// preparedName is a name, or the base of a subtree, made ready once for any
// number of comparisons.
type preparedName struct {
	name pkix.GeneralName
	// ok is false for a name that cannot be compared.
	ok bool
	// host is the folded domain name or host, and local the local part of a
	// mailbox. at marks a constraint that names a mailbox.
	host, local string
	at          bool
	// rdns has one key for each relative name of a directoryName.
	rdns []string
	// size is what one comparison may read.
	size int
}

// preparedConstraints is one set of name constraints made ready.
type preparedConstraints struct {
	permitted, excluded []preparedName
	// size is the sum of the sizes of the bases.
	size int
	// broken says why the constraints cannot be evaluated.
	broken string
}

func directoryKeys(p *preparedName) {
	for _, r := range p.name.Directory.RDNs {
		key := pkix.Name{RDNs: []pkix.RDN{r}}.MatchKey()
		p.rdns = append(p.rdns, key)
		p.size += len(key)
	}
}

// prepareName readies a name of a certificate.
func prepareName(g pkix.GeneralName) preparedName {
	p := preparedName{name: g, size: len(g.Text) + len(g.IP)}
	switch g.Kind {
	case pkix.DNSName:
		p.host = strings.ToLower(strings.TrimSuffix(g.Text, "."))
		p.ok = constrainable(p.host)
	case pkix.RFC822Name:
		at := strings.LastIndexByte(g.Text, '@')
		if at < 1 || strings.Count(g.Text, "@") != 1 && g.Text[0] != '"' || !constrainable(strings.ToLower(g.Text[at+1:])) {
			break
		}
		p.local, p.host, p.ok = g.Text[:at], strings.ToLower(strings.TrimSuffix(g.Text[at+1:], ".")), true
	case pkix.URIName:
		u, err := url.Parse(g.Text)
		if err != nil || u.Host == "" {
			break
		}
		p.host = strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		_, err = netip.ParseAddr(p.host)
		p.ok = err != nil && constrainable(p.host)
	case pkix.IPAddress:
		p.ok = len(g.IP) == 4 || len(g.IP) == 16
	case pkix.DirectoryName:
		directoryKeys(&p)
		p.ok = true
	case pkix.RegisteredID:
		p.ok = true
	}
	// otherName, x400Address and ediPartyName have no defined subtrees.
	return p
}

// prepareBase readies the base of a subtree.
func prepareBase(g pkix.GeneralName) preparedName {
	p := preparedName{name: g, size: len(g.Text) + len(g.IP)}
	switch g.Kind {
	case pkix.DNSName:
		p.host = strings.ToLower(strings.TrimSuffix(g.Text, "."))
	case pkix.RFC822Name:
		if i := strings.LastIndexByte(g.Text, '@'); i >= 0 {
			p.at, p.local, p.host = true, g.Text[:i], strings.ToLower(g.Text[i+1:])
		} else {
			p.host = strings.ToLower(g.Text)
		}
	case pkix.URIName:
		p.host = strings.ToLower(g.Text)
	case pkix.DirectoryName:
		directoryKeys(&p)
	}
	return p
}

func (e *engine) constraints(nc *pkix.NameConstraints) *preparedConstraints {
	if c, ok := e.nameConstraints[nc]; ok {
		return c
	}
	c := &preparedConstraints{}
	add := func(list []preparedName, subtrees []pkix.GeneralSubtree) []preparedName {
		for _, t := range subtrees {
			switch {
			case t.Minimum != 0 || t.Maximum != nil:
				c.broken = "a subtree with minimum or maximum cannot be evaluated"
			case t.Base.Kind == pkix.IPAddress && !validSubnet(t.Base.IP):
				c.broken = "an iPAddress constraint is not an address and a mask"
			}
			p := prepareBase(t.Base)
			c.size += p.size
			list = append(list, p)
		}
		return list
	}
	c.permitted = add(nil, nc.Permitted)
	c.excluded = add(nil, nc.Excluded)
	if e.nameConstraints == nil {
		e.nameConstraints = map[*pkix.NameConstraints]*preparedConstraints{}
	}
	e.nameConstraints[nc] = c
	return c
}

// names returns the names of the certificate, prepared once.
func (n *node) names(target bool) []preparedName {
	i := 0
	if target {
		i = 1
	}
	if n.prepared[i] == nil {
		list := []preparedName{}
		for _, g := range subjectNames(n, target) {
			list = append(list, prepareName(g))
		}
		n.prepared[i] = list
	}
	return n.prepared[i]
}

// checkNames holds the names of one certificate to every set of constraints
// above it. The budget is spent by comparisons and by the octets they read.
func (e *engine) checkNames(a *attempt, p int, n *node, constraints []*pkix.NameConstraints, budget *int) {
	const ref = "RFC 5280 6.1.3 (b)"
	info := n.read()
	fail := func(why string) { a.fail(RuleNameConstraints, p, ref, why) }
	if slices.ContainsFunc(info.broken, oidSubjectAltName.Equal) {
		fail("the subject alternative name cannot be read, so it cannot be held to the constraints")
	}
	names := n.names(p == 0)
	for _, nc := range constraints {
		c := e.constraints(nc)
		if c.broken != "" {
			fail(c.broken)
			return
		}
		count := len(c.permitted) + len(c.excluded)
		for i := range names {
			g := &names[i]
			cost := int64(count+1) + (int64(g.size)*int64(count)+int64(c.size))/64
			if cost > int64(*budget) {
				*budget = -1
				e.limit()
				fail("too many name comparisons")
				a.add(RuleLimit, Undecided, p, ref, "too many name comparisons")
				return
			}
			*budget -= int(cost)
			constrained, permitted := false, false
			for j := range c.permitted {
				t := &c.permitted[j]
				if !sameForm(g.name, t.name) {
					continue
				}
				constrained = true
				ok, evaluated := within(g, t, false)
				if !evaluated {
					fail("a name cannot be evaluated against the constraints")
				}
				permitted = permitted || ok
			}
			if constrained && !permitted {
				fail("a name is outside the permitted subtrees")
			}
			for j := range c.excluded {
				t := &c.excluded[j]
				if !sameForm(g.name, t.name) {
					continue
				}
				in, evaluated := within(g, t, true)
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
func within(g, base *preparedName, excluded bool) (in, evaluated bool) {
	if !g.ok {
		return false, false
	}
	switch g.name.Kind {
	case pkix.DNSName:
		if inDomain(g.host, base.host) {
			return true, true
		}
		// "*.example.com" also stands for "host.example.com".
		if rest, wild := strings.CutPrefix(g.host, "*."); excluded && wild {
			label, parent, ok := strings.Cut(base.host, ".")
			return ok && label != "" && parent == rest, true
		}
		return false, true
	case pkix.RFC822Name:
		if base.at {
			// A leading "@" names every mailbox at the host.
			return (base.local == "" || g.local == base.local) && g.host == base.host, true
		}
		return inHost(g.host, base.host), true
	case pkix.URIName:
		return inHost(g.host, base.host), true
	case pkix.IPAddress:
		ip, subnet := g.name.IP, base.name.IP
		if len(subnet) != 2*len(ip) {
			return false, true
		}
		mask := subnet[len(ip):]
		for i := range ip {
			if ip[i]&mask[i] != subnet[i]&mask[i] {
				return false, true
			}
		}
		return true, true
	case pkix.DirectoryName:
		n := len(base.rdns)
		return n <= len(g.rdns) && slices.Equal(g.rdns[:n], base.rdns), true
	case pkix.RegisteredID:
		return g.name.OID.Equal(base.name.OID), true
	}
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
