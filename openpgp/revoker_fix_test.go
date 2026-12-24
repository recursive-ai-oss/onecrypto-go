package openpgp

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/openpgp/packet"
)

// Revocations that name no known revoker are matched against the keys given
// without searching all of them for each.
func TestGivenRevokersCost(t *testing.T) {
	clean, revoker, _ := designatedRevocation(t, false)
	at := timeOf(clean.Primary.Public.Created + 60)
	stranger := publicOf(t, newCertificate(t, Curve25519Legacy))
	const revocations, revokers = 1000, 500
	unnamed := junk(clean.UserIDs[0].Signatures[0], packet.SigKeyRevocation, revocations)
	for _, f := range unnamed {
		s := f.Packet.(*packet.Signature)
		s.Hashed, s.Unhashed = slices.Clone(s.Hashed[:1]), nil
		s.Hashed = append(s.Hashed, subpacket(packet.SubIssuerFingerprint, false, append([]byte{4}, bytes.Repeat([]byte{7}, 20)...)...))
	}
	hostile := parsed(t, slices.Concat(clean.packets[:1], badDesignations(clean, revoker, maxSelfChecks+1), unnamed, clean.packets[1:]))
	given := slices.Repeat(Keyring{stranger}, revokers)
	var s KeyState
	allocations := testing.AllocsPerRun(1, func() { s = hostile.Primary.State(at, nil, given...) })
	if !s.UncheckedRevocation {
		t.Fatalf("setup: %+v", s)
	}
	// A search of every key for every revocation would take 500,000 at least.
	if allocations > 100*(revocations+revokers) || allocations >= revocations*revokers/2 {
		t.Error(allocations, "allocations")
	}
}

// A designation that cannot be judged does not hide the revocation it may name
// the maker of.
func TestUnjudgedDesignation(t *testing.T) {
	clean, revoker, revoked := designatedRevocation(t, false)
	at := timeOf(clean.Primary.Public.Created + 60)
	designation := revoked.packets[2].Packet.(*packet.Signature)
	for name, change := range map[string]func(*packet.Signature){
		"refused by the policy": func(s *packet.Signature) { s.Hash = packet.SHA1 },
		"unknown critical subpacket": func(s *packet.Signature) {
			s.Hashed = append(slices.Clone(s.Hashed), subpacket(100, true, 1))
		},
	} {
		// A new value: a copy would be written with the bytes it was read from.
		d := designation
		changed := &packet.Signature{Version: d.Version, Type: d.Type, Algorithm: d.Algorithm, Hash: d.Hash, Salt: d.Salt,
			Hashed: d.Hashed, Unhashed: d.Unhashed, MPIs: d.MPIs, Raw: d.Raw, HashPrefix: d.HashPrefix}
		change(changed)
		packets := slices.Clone(revoked.packets)
		packets[2] = &packet.Framed{Packet: changed}
		c := parsed(t, packets)
		s := c.Primary.State(at, nil, revoker)
		if s.Valid || !s.Revoked || strings.Contains(s.Reason, "by a designated revoker") {
			t.Errorf("%s, revoker given: %+v", name, s)
		}
		if s := c.Primary.State(at, nil); !s.UncheckedRevocation {
			t.Errorf("%s, revoker not given: %+v", name, s)
		}
	}
}

// The keys a message is decrypted with do not reach the signer the result
// names.
func TestResultSignerWithoutSecretKeys(t *testing.T) {
	c := newCertificate(t, Curve25519)
	msg, err := EncryptBytes([]byte("x"), Keyring{c}, &EncryptOptions{Signers: []Signer{{Certificate: c}}})
	if err != nil {
		t.Fatal(err)
	}
	_, r, err := DecryptBytes(msg, Keyring{c}, &DecryptOptions{Verify: &VerifyOptions{Signers: Keyring{publicOf(t, c)}}})
	if err != nil || len(r.Signatures) != 1 {
		t.Fatal(err)
	}
	if r.Signatures[0].Signer.HasSecret() {
		t.Error("the signer holds secret keys")
	}
}
