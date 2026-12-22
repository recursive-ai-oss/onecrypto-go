package online

import "net/netip"

// Guard says which addresses an untrusted URL may reach. The zero value
// permits public addresses only.
type Guard struct {
	// Permit lists ranges that are reachable although the rules refuse them,
	// for example that of an internal OCSP responder. An IPv4-mapped IPv6
	// address is matched as the IPv4 address in it.
	Permit []netip.Prefix
	// AllowPrivateAddresses turns the address rules off. Anyone who can put a
	// URL into a certificate or message the program reads can then make it
	// connect to services on its own host and network.
	AllowPrivateAddresses bool
}

func prefixes(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(s))
	for i, p := range s {
		out[i] = netip.MustParsePrefix(p)
	}
	return out
}

// The IANA IPv4 and IPv6 Special-Purpose Address Registries (RFC 6890).
var (
	blocked4 = prefixes(
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		// A platform metadata service on an otherwise public address.
		"168.63.129.16/32",
	)
	// Within global unicast; everything outside it is refused anyway.
	blocked6 = prefixes(
		"2001::/32", "2001:2::/48", "2001:10::/28", "2001:20::/28", "2001:db8::/32", "3fff::/20",
	)
	globalUnicast = netip.MustParsePrefix("2000::/3")
	nat64         = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour     = netip.MustParsePrefix("2002::/16")
)

// Blocked reports whether an untrusted URL may not reach a. Invalid addresses
// and addresses with a zone are refused.
func (g Guard) Blocked(a netip.Addr) bool {
	if g.AllowPrivateAddresses {
		return false
	}
	if !a.IsValid() || a.Zone() != "" {
		return true
	}
	a = a.Unmap()
	for _, p := range g.Permit {
		if p.Contains(a) {
			return false
		}
	}
	return special(a)
}

func special(a netip.Addr) bool {
	contains := func(list []netip.Prefix) bool {
		for _, p := range list {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	if a.Is4() {
		return contains(blocked4)
	}
	b := a.As16()
	switch {
	case nat64.Contains(a):
		// RFC 6052: the packet ends up at the IPv4 address inside.
		return special(netip.AddrFrom4([4]byte(b[12:16])))
	case sixToFour.Contains(a):
		// RFC 3056: as above, the site's IPv4 address.
		return special(netip.AddrFrom4([4]byte(b[2:6])))
	case !globalUnicast.Contains(a):
		return true
	}
	return contains(blocked6)
}
