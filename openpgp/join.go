package openpgp

import (
	"bytes"
	"crypto/sha256"
	"slices"

	"recursiveai.org/go/onecrypto/openpgp/packet"
)

// Anyone can append a copy that lacks a revocation, to a certificate or to a
// file of them, and a caller can hold an old copy beside a new one. A copy
// judged by itself would answer for less than is known, so copies are put
// together: the subkeys, user IDs and user attributes of one certificate, and
// whole certificates of one primary key. The join is linear and verifies
// nothing; the signatures of all copies are judged as those of one, within the
// same bounds, and a signature that several carry is kept once.

// joinCopies joins the copies found among the packets of one input. A
// certificate takes the place of its first copy, and packets without copies are
// returned as they are.
func joinCopies(list []*packet.Framed) ([]*packet.Framed, error) {
	var segments [][]*packet.Framed // from one primary key to the next
	start := 0
	for i := 1; i <= len(list); i++ {
		if i < len(list) && !isPrimaryKey(list[i]) {
			continue
		}
		segments = append(segments, list[start:i])
		start = i
	}
	var groups [][][]*packet.Framed // the copies of each certificate
	var at map[string]int
	for _, s := range segments {
		// What does not start with a key of a known version is left to the
		// reader, which skips or refuses it.
		var id string
		if len(segments) > 1 {
			switch p := s[0].Packet.(type) {
			case *packet.PublicKey:
				id = string(p.Fingerprint())
			case *packet.SecretKey:
				id = string(p.Fingerprint())
			}
		}
		if id != "" {
			if i, ok := at[id]; ok {
				groups[i] = append(groups[i], s)
				continue
			}
			if at == nil {
				at = map[string]int{}
			}
			at[id] = len(groups)
		}
		groups = append(groups, [][]*packet.Framed{s})
	}
	var out []*packet.Framed
	for _, g := range groups {
		one, err := joinOne(g)
		if err != nil {
			return nil, err
		}
		out = append(out, one...)
	}
	return out, nil
}

func isPrimaryKey(f *packet.Framed) bool {
	t := f.Packet.Tag()
	return t == packet.TagPublicKey || t == packet.TagSecretKey
}

// joinOne makes one certificate of the copies of it, each the packets from its
// primary key on. The packets are not changed.
func joinOne(copies [][]*packet.Framed) ([]*packet.Framed, error) {
	switch copies[0][0].Packet.(type) {
	case *packet.PublicKey, *packet.SecretKey:
	default:
		return copies[0], nil
	}
	first := map[string]*component{}
	copied := map[*component]bool{}
	var kept []*component
	grown := false // a later copy has a part of its own
	// The secret part may be in one copy only.
	add := func(x, p *component) {
		if secretRank(p.head) > secretRank(x.head) {
			x.head = p.head
		}
		x.sigs = append(x.sigs, p.sigs...)
		copied[x] = true
	}
	for n, list := range copies {
		parts, err := components(list)
		if err != nil {
			return nil, err
		}
		if n == 0 {
			kept = append(kept, parts[0])
		} else {
			add(kept[0], parts[0])
		}
		for _, p := range parts[1:] {
			if x := first[p.id]; x != nil {
				add(x, p)
				continue
			}
			first[p.id] = p
			kept = append(kept, p)
			grown = grown || n > 0
		}
	}
	if len(copied) == 0 {
		return copies[0], nil
	}
	if grown {
		// User IDs stay ahead of the subkeys (RFC 9580 10.1).
		slices.SortStableFunc(kept[1:], func(a, b *component) int {
			switch x, y := isSubkeyComponent(a), isSubkeyComponent(b); {
			case x == y:
				return 0
			case x:
				return 1
			}
			return -1
		})
	}
	// A signature carried by several copies is one, so that copies neither add
	// work nor count against the bounds of a list.
	for x := range copied {
		seen := map[string]bool{}
		sigs := x.sigs[:0]
		for _, f := range x.sigs {
			if f.Packet.Tag() == packet.TagSignature {
				body, err := f.Packet.AppendBody(nil)
				if err != nil {
					return nil, err
				}
				if seen[string(body)] {
					continue
				}
				seen[string(body)] = true
			}
			sigs = append(sigs, f)
		}
		x.sigs = sigs
	}
	return flatten(kept), nil
}

// secretRank orders the forms a key packet comes in by how much of the secret
// key they hold: none, a stub for a key held elsewhere, the key.
func secretRank(f *packet.Framed) int {
	s, ok := f.Packet.(*packet.SecretKey)
	if !ok {
		return 0
	}
	if k := s.Protection.S2K; k != nil && k.Type == packet.S2KGNU && !(s.Algorithm == packet.Kyber && isGnuPGComposite(k)) {
		return 1
	}
	return 2
}

// together returns c with what the copies of it among lists hold, or c itself
// when they hold no other value of its primary key. Nothing given is changed.
func together(c *Certificate, lists ...Keyring) (*Certificate, error) {
	var others []*Certificate
	for _, l := range lists {
		for _, o := range l {
			if o != c && o != nil && bytes.Equal(o.Primary.fingerprint, c.Primary.fingerprint) {
				others = append(others, o)
			}
		}
	}
	return union(c, others)
}

// union is a new certificate holding what c and others, copies of it, hold, or
// c when there is no other. The secret parts of c come first.
func union(c *Certificate, others []*Certificate) (*Certificate, error) {
	if len(others) == 0 {
		return c, nil
	}
	seen := map[*Certificate]bool{c: true}
	copies := [][]*packet.Framed{c.packets}
	for _, o := range others {
		if !seen[o] {
			seen[o] = true
			copies = append(copies, o.packets)
		}
	}
	if len(copies) == 1 {
		return c, nil
	}
	list, err := joinOne(copies)
	if err != nil {
		return nil, err
	}
	return certificateOf(list)
}

// oneEach returns one certificate for each primary key of list, in the order in
// which they first appear, each with what its copies in list and in more hold.
func oneEach(list Keyring, more ...Keyring) (Keyring, error) {
	if len(list) == 0 {
		return list, nil
	}
	if len(list) == 1 {
		c, err := together(list[0], more...)
		if err != nil || c == list[0] {
			return list, err
		}
		return Keyring{c}, nil
	}
	at := make(map[string]int, len(list))
	out := make(Keyring, 0, len(list))
	others := map[int][]*Certificate{}
	for _, c := range list {
		if c == nil {
			out = append(out, c) // for the caller to refuse
			continue
		}
		if i, ok := at[string(c.Primary.fingerprint)]; ok {
			others[i] = append(others[i], c)
			continue
		}
		at[string(c.Primary.fingerprint)] = len(out)
		out = append(out, c)
	}
	for _, l := range more {
		for _, c := range l {
			if c == nil {
				continue
			}
			if i, ok := at[string(c.Primary.fingerprint)]; ok && c != out[i] {
				others[i] = append(others[i], c)
			}
		}
	}
	for i, o := range others {
		c, err := union(out[i], o)
		if err != nil {
			return nil, err
		}
		out[i] = c
	}
	return out, nil
}

// without returns the certificates of list whose primary key none of other has.
func without(list, other Keyring) Keyring {
	if len(other) == 0 {
		return list
	}
	has := make(map[string]bool, len(other))
	for _, c := range other {
		if c != nil {
			has[string(c.Primary.fingerprint)] = true
		}
	}
	return slices.DeleteFunc(slices.Clone(list), func(c *Certificate) bool { return c != nil && has[string(c.Primary.fingerprint)] })
}

// same returns the key of c that has the fingerprint of k and stands where k
// does, as the primary key or a subkey, or nil.
func (c *Certificate) same(k *Key) *Key {
	if k.IsPrimary() {
		return c.Primary
	}
	for _, s := range c.Subkeys {
		if bytes.Equal(s.fingerprint, k.fingerprint) {
			return s
		}
	}
	return nil
}

// secretKeys lists the keys of ring that hold secret data. A key given twice
// with the same secret data is listed once, so that copies neither add work nor
// use up the bound on private key operations; copies that protect the secret
// differently all stay, as a passphrase may open one only.
func secretKeys(ring Keyring) []*Key {
	var out []*Key
	first := map[string]*Key{}
	var seen map[string]bool
	data := func(id string, k *Key) (string, bool) {
		b, err := k.Secret.AppendBody(nil)
		if err != nil {
			return "", false
		}
		defer clear(b)
		sum := sha256.Sum256(b)
		return id + string(sum[:]), true
	}
	for _, c := range ring {
		for _, k := range c.Keys() {
			if k.Secret == nil {
				continue
			}
			if len(ring) > 1 {
				// Both fingerprints, as the certificate that a key belongs to
				// is part of the answer.
				id := string(c.Primary.fingerprint) + string(k.fingerprint)
				if f := first[id]; f == nil {
					first[id] = k
				} else {
					if seen == nil {
						seen = map[string]bool{}
					}
					if d, ok := data(id, f); ok {
						seen[d] = true
					}
					if d, ok := data(id, k); ok {
						if seen[d] {
							continue
						}
						seen[d] = true
					}
				}
			}
			out = append(out, k)
		}
	}
	return out
}
