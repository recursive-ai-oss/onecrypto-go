package gnupg_test

import (
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/gnupg"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

// A certificate that a bound kept from being judged is reported as that, not as
// revoked or expired.
func TestLimitReachedNotRevoked(t *testing.T) {
	root, other := newParty(t, "root <root@example.org>"), newParty(t, "other <other@example.org>")
	// Revocations in the holder's name that do not check, made by changing
	// the hash prefix of one that does.
	target := other.signed(t, other.c, "", packet.SigKeyRevocation)
	var revocation *packet.Signature
	for _, s := range target.Primary.Signatures {
		if s.Type == packet.SigKeyRevocation {
			revocation = s
		}
	}
	var b strings.Builder
	if _, err := other.c.WriteTo(&b); err != nil {
		t.Fatal(err)
	}
	list, err := packet.Parse([]byte(b.String()), policy.Limits{}.WithDefaults())
	if err != nil {
		t.Fatal(err)
	}
	var out []byte
	for i, f := range list {
		if out, err = packet.AppendPacket(out, f.Packet); err != nil {
			t.Fatal(err)
		}
		for j := 0; i == 0 && j <= 32; j++ {
			// A new value: a copy would be written with the bytes it was read from.
			s := revocation
			forged := packet.Signature{Version: s.Version, Type: revocation.Type, Algorithm: s.Algorithm, Hash: s.Hash, Salt: s.Salt,
				Hashed: s.Hashed, Unhashed: s.Unhashed, MPIs: s.MPIs, Raw: s.Raw, HashPrefix: [2]byte{byte(j), ^s.HashPrefix[1]}}
			if out, err = packet.AppendPacket(out, &forged); err != nil {
				t.Fatal(err)
			}
		}
	}
	ring, err := openpgp.ParseCertificates(out, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	n, err := gnupg.NewNetwork(openpgp.Keyring{root.c, ring[0]}, nil)
	if err != nil {
		t.Fatal(err)
	}
	fp, id := ring[0].Fingerprint(), "other <other@example.org>"
	a, err := n.Authenticate([][]byte{root.c.Fingerprint()}, fp, id, 0)
	if err != nil || a.Authenticated || !strings.Contains(a.Reason, "limit") {
		t.Error(a.Reason, err)
	}
	validity, err := n.Classic(map[string]gnupg.OwnerTrust{string(fp): gnupg.TrustUltimate}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if v := validity[string(fp)][id]; v != gnupg.ValidityUnknown {
		t.Error("validity:", v)
	}
}
