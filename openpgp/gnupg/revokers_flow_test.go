package gnupg_test

import (
	"bytes"
	"slices"
	"testing"

	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/gnupg"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

// A key its designated revoker has revoked stays revoked in the trust
// computation when others' certificates are named as revokers ahead of it.
func TestCrowdedRevoker(t *testing.T) {
	const name = "Member <member@example.org>"
	member, revoker := newParty(t, name), newParty(t, "Revoker <revoker@example.org>")
	naming := func(c *openpgp.Certificate) packet.Subpacket {
		return packet.Subpacket{Type: packet.SubRevocationKey,
			Data: append([]byte{0x80, byte(c.Primary.Algorithm())}, c.Fingerprint()...)}
	}
	designated := member.vouch(t, member.c, "", naming(revoker.c))
	revoked := revoker.signed(t, designated, "", packet.SigKeyRevocation)

	var others openpgp.Keyring
	var junk []byte
	for i := range 32 {
		other := newParty(t, "other").c
		others = append(others, other)
		var err error
		s := &packet.Signature{Version: 4, Type: packet.SigDirectKey,
			Algorithm: member.c.Primary.Algorithm(), Hash: packet.SHA512, Hashed: []packet.Subpacket{naming(other)},
			HashPrefix: [2]byte{byte(i), 1}}
		if s.Algorithm == packet.Ed25519 {
			s.Raw = bytes.Repeat([]byte{1}, 64)
		} else {
			s.MPIs = []packet.MPI{packet.NewMPI([]byte{1}), packet.NewMPI([]byte{1})}
		}
		if junk, err = packet.AppendPacket(junk, s); err != nil {
			t.Fatal(err)
		}
	}
	var b bytes.Buffer
	if _, err := revoked.WriteTo(&b); err != nil {
		t.Fatal(err)
	}
	list, err := packet.Parse(b.Bytes(), policy.Limits{}.WithDefaults())
	if err != nil {
		t.Fatal(err)
	}
	key, err := packet.Append(nil, list[0])
	if err != nil {
		t.Fatal(err)
	}
	for what, data := range map[string][]byte{
		"alone":   b.Bytes(),
		"crowded": slices.Concat(key, junk, b.Bytes()[len(key):]),
	} {
		ring, err := openpgp.ParseCertificates(data, policy.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		n, err := gnupg.NewNetwork(append(slices.Clone(others), ring[0], revoker.c), nil)
		if err != nil {
			t.Fatal(err)
		}
		a, err := n.Authenticate([][]byte{ring[0].Fingerprint()}, ring[0].Fingerprint(), name, 0)
		if err != nil || a.Authenticated {
			t.Error(what, "a revoked key is authenticated", err)
		}
	}
}
