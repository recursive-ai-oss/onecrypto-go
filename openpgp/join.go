package openpgp

import (
	"recursiveai.org/go/onecrypto/openpgp/packet"
)

// joinCopies makes one component of the copies of a subkey, a user ID or a user
// attribute within a certificate, as Merge does, with the signatures of all of
// them. Anyone can append a copy that lacks a revocation, so a copy judged by
// itself would answer for less than the certificate says. Certificates without
// copies are returned as they are.
func joinCopies(list []*packet.Framed) ([]*packet.Framed, error) {
	var out []*packet.Framed
	start := 0
	for i := 1; i <= len(list); i++ {
		if i < len(list) && !isPrimaryKey(list[i]) {
			continue
		}
		one, err := joinOne(list[start:i])
		if err != nil {
			return nil, err
		}
		out = append(out, one...)
		start = i
	}
	return out, nil
}

func isPrimaryKey(f *packet.Framed) bool {
	t := f.Packet.Tag()
	return t == packet.TagPublicKey || t == packet.TagSecretKey
}

// joinOne is joinCopies for the packets from one primary key to the next.
func joinOne(list []*packet.Framed) ([]*packet.Framed, error) {
	// What does not start with a key of a known version is left to the reader,
	// which skips or refuses it.
	switch list[0].Packet.(type) {
	case *packet.PublicKey, *packet.SecretKey:
	default:
		return list, nil
	}
	parts, err := components(list)
	if err != nil {
		return nil, err
	}
	first := map[string]*component{}
	copied := map[*component]bool{}
	kept := parts[:1]
	for _, p := range parts[1:] {
		x := first[p.id]
		if x == nil {
			first[p.id] = p
			kept = append(kept, p)
			continue
		}
		// The secret part may be in one copy only.
		if secretRank(p.head) > secretRank(x.head) {
			x.head = p.head
		}
		x.sigs = append(x.sigs, p.sigs...)
		copied[x] = true
	}
	if len(copied) == 0 {
		return list, nil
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
