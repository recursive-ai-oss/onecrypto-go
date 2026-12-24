package openpgp

import (
	"errors"
	"slices"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/openpgp/packet"
)

func TestDesignatedRevoker(t *testing.T) {
	gen := func(id string) *Certificate {
		c, err := Generate(&GenerateOptions{UserIDs: []string{id}})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	victim, revoker, stranger := gen("victim"), gen("revoker"), gen("stranger")
	e, err := victim.edit(nil)
	if err != nil {
		t.Fatal(err)
	}
	named := append([]byte{0x80, byte(revoker.Primary.Algorithm())}, revoker.Fingerprint()...)
	designation, err := e.selfSign(packet.SigDirectKey, nil, nil, subpacket(packet.SubRevocationKey, false, named...))
	if err != nil {
		t.Fatal(err)
	}
	put(e.componentOf(victim.Primary), designation, nil)
	if err := e.apply(); err != nil {
		t.Fatal(err)
	}

	// revokeBy puts a revocation of the victim, made by another certificate,
	// on a copy.
	revokeBy := func(by *Certificate, spoil bool) *Certificate {
		c, err := victim.WithoutSecrets()
		if err != nil {
			t.Fatal(err)
		}
		signer, err := by.edit(nil)
		if err != nil {
			t.Fatal(err)
		}
		signer.c = c
		s, err := signer.signature(signer.key, packet.SigKeyRevocation, nil, nil, nil, subpacket(packet.SubReasonForRevocation, false, 2))
		if err != nil {
			t.Fatal(err)
		}
		if spoil {
			s.Salt = slices.Clone(s.Salt)
			s.MPIs, s.Raw = nil, make([]byte, 64)
		}
		list, err := components(c.packets)
		if err != nil {
			t.Fatal(err)
		}
		put(list[0], s, nil)
		if err := c.replace(flatten(list)); err != nil {
			t.Fatal(err)
		}
		return c
	}
	for _, x := range []struct {
		name              string
		c                 *Certificate
		given             []*Certificate
		valid, unverified bool
	}{
		{"given", revokeBy(revoker, false), []*Certificate{revoker}, false, false},
		{"not given", revokeBy(revoker, false), nil, true, true},
		{"forged", revokeBy(revoker, true), []*Certificate{revoker}, true, false},
		{"stranger", revokeBy(stranger, false), []*Certificate{stranger, revoker}, true, false},
	} {
		sweep(t, x.c, x.c.Primary, e.o.Time, x.given...)
		s := x.c.Primary.State(e.o.Time, nil, x.given...)
		if s.Valid != x.valid || s.UncheckedRevocation != x.unverified || s.Revoked == x.valid {
			t.Errorf("%s: %+v", x.name, s)
		}
		_, err := EncryptBytes(nil, Keyring{x.c}, &EncryptOptions{Revokers: x.given})
		if x.valid != (err == nil) || err != nil && !errors.Is(err, onecrypto.ErrPolicy) {
			t.Errorf("%s: encrypting: %v", x.name, err)
		}
	}
}
