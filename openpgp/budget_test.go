package openpgp

import (
	"errors"
	"math/big"
	"slices"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

// otherSubkey returns the packet of sub as of another creation time, which
// makes it a different key.
func otherSubkey(c *Certificate, sub *Key, i int) *packet.Framed {
	k := *c.packets[subkeyIndex(c, sub)].Packet.(*packet.PublicKey)
	k.Created -= uint32(i + 1)
	return &packet.Framed{Packet: &k}
}

// flood returns n subkeys like sub, each with as many bindings that do not
// check as one list is tried for.
func flood(c *Certificate, sub *Key, n int) []*packet.Framed {
	bindings := unsound(sub.Signatures[0], packet.SigSubkeyBinding, maxSelfChecks)
	var out []*packet.Framed
	for i := range n {
		out = append(out, otherSubkey(c, sub, i))
		out = append(out, bindings...)
	}
	return out
}

func subkeyIndex(c *Certificate, sub *Key) int {
	return slices.IndexFunc(c.packets, func(f *packet.Framed) bool {
		p, ok := f.Packet.(*packet.PublicKey)
		return ok && p.Subkey && slices.Equal(p.Fingerprint(), sub.Fingerprint())
	})
}

func parsed(t testing.TB, packets []*packet.Framed) *Certificate {
	t.Helper()
	ring, err := ParseCertificates(packetOctets(t, packets), policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	return ring[0]
}

func packetOctets(t testing.TB, lists ...[]*packet.Framed) []byte {
	t.Helper()
	var data []byte
	var err error
	for _, f := range slices.Concat(lists...) {
		if data, err = packet.Append(data, f); err != nil {
			t.Fatal(err)
		}
	}
	return data
}

func publicOf(t testing.TB, c *Certificate) *Certificate {
	t.Helper()
	p, err := c.WithoutSecrets()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// Anyone can append subkeys with bad bindings to a certificate, and whoever
// makes one chooses how many it has: the checks of one judgement are counted
// together.
func TestCheckBudget(t *testing.T) {
	c := publicOf(t, newCertificate(t, Curve25519))
	sub := c.Subkeys[0]
	at := timeOf(c.Primary.Public.Created + 60)
	i := subkeyIndex(c, sub)
	junk := flood(c, sub, maxJudgementCost/maxSelfChecks+1)

	// Junk behind the holder's own keys takes nothing from them.
	after := parsed(t, slices.Concat(c.packets, junk))
	if keys := after.EncryptionKeys(at, nil); len(keys) != 1 {
		t.Error("junk after the subkey:", len(keys), "encryption keys")
	}
	if _, err := after.SigningKey(at, nil); err != nil {
		t.Error("junk after the subkey:", err)
	}

	// Junk ahead of it uses the budget up: nothing unjudged is used.
	before := parsed(t, slices.Concat(c.packets[:i], junk, c.packets[i:]))
	if keys := before.EncryptionKeys(at, nil); len(keys) != 0 {
		t.Error("junk before the subkey:", len(keys), "encryption keys")
	}
	_, err := EncryptBytes([]byte("x"), []*Certificate{before}, &EncryptOptions{Time: at})
	if !errors.Is(err, onecrypto.ErrLimit) {
		t.Error("encrypting:", err)
	}
	// The primary key was judged in full, and a key asked for by itself is.
	if _, err := before.SigningKey(at, nil); err != nil {
		t.Error(err)
	}
	if s := before.Subkeys[len(before.Subkeys)-1].State(at, nil); !s.Valid {
		t.Error("the subkey alone:", s.Reason)
	}

	// One subkey has its own bound, however many signatures it carries.
	one := append([]*packet.Framed{otherSubkey(c, sub, 0)}, unsound(sub.Signatures[0], packet.SigSubkeyBinding, 2*maxJudgementCost)...)
	hostile := parsed(t, slices.Concat(c.packets[:i], one, c.packets[i:]))
	if keys := hostile.EncryptionKeys(at, nil); len(keys) != 1 {
		t.Error("one hostile subkey:", len(keys), "encryption keys")
	}

	// Many subkeys that check are all found.
	many := newCertificate(t, Curve25519)
	for range 100 {
		if _, err := many.AddSubkey(Curve25519, UsageEncryptStorage, nil); err != nil {
			t.Fatal(err)
		}
	}
	if keys := many.EncryptionKeys(timeOf(many.Subkeys[100].Public.Created+60), nil); len(keys) != 101 {
		t.Error("many subkeys:", len(keys))
	}

	// A revocation of the primary key is read before anything else.
	revoked := publicOf(t, newCertificate(t, Curve25519))
	sigs := revoked.UserIDs[0].Signatures
	holder := newCertificate(t, Curve25519)
	if err := holder.Revoke(holder.Primary, RevocationReason{Code: 2}, nil); err != nil {
		t.Fatal(err)
	}
	stuffed := parsed(t, slices.Concat(holder.packets[:1], revocations(holder.packets), unsound(sigs[0], packet.SigDirectKey, maxFailedChecks+1), withoutRevocations(holder.packets[1:])))
	if s := stuffed.Primary.State(timeOf(holder.Primary.Public.Created+60), nil); s.Valid || !s.Revoked {
		t.Error("revoked and stuffed:", s.Valid, s.Revoked, s.Reason)
	}
}

func isKeyRevocation(f *packet.Framed) bool {
	s, ok := f.Packet.(*packet.Signature)
	return ok && s.Type == packet.SigKeyRevocation
}

func revocations(p []*packet.Framed) []*packet.Framed {
	return slices.DeleteFunc(slices.Clone(p), func(f *packet.Framed) bool { return !isKeyRevocation(f) })
}

func withoutRevocations(p []*packet.Framed) []*packet.Framed {
	return slices.DeleteFunc(slices.Clone(p), isKeyRevocation)
}

// sweep judges k of c with every amount of the budget already used, up to all of
// it. Wherever it runs out, the answer is never better than the full one.
func sweep(t *testing.T, c *Certificate, k *Key, at time.Time, revokers ...*Certificate) {
	t.Helper()
	full := k.State(at, nil, revokers...)
	limited := false
	for left := range 24 {
		j := c.judge(at, at, nil)
		j.revokers, j.cost = revokers, maxJudgementCost-left
		s := j.state(k)
		limited = limited || s.LimitReached
		if s.LimitReached && (s.Valid || s.Revoked) || s.Valid && (!full.Valid || s.Usage != full.Usage) || s.Revoked && !full.Revoked {
			t.Errorf("%d checks left: %+v, in full %+v", left, s, full)
		}
	}
	if !limited {
		t.Error("the budget never ran out")
	}
}

func TestCheckBudgetNeverHelps(t *testing.T) {
	for _, revoke := range []int{-1, 0, 1, 2} {
		c := newCertificate(t, Curve25519)
		signing, err := c.AddSubkey(Curve25519, UsageSign, nil)
		if err != nil {
			t.Fatal(err)
		}
		keys := c.Keys()
		if revoke >= 0 {
			if err := c.Revoke(keys[revoke], RevocationReason{Code: 2}, nil); err != nil {
				t.Fatal(err)
			}
		}
		at := timeOf(signing.Public.Created + 60)
		for _, k := range c.Keys() {
			sweep(t, c, k, at)
		}
	}
}

// A large modulus and a long exponent count for what they cost.
func TestCheckBudgetLargeKey(t *testing.T) {
	c := newCertificate(t, Curve25519)
	n := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 16384), big.NewInt(1))
	key := &Key{Public: &packet.PublicKey{Version: 4, Algorithm: packet.RSA,
		MPIs: []packet.MPI{packet.NewMPI(n.Bytes()), packet.NewMPI([]byte{0x7f, 0xff, 0xff, 0xff})}}}
	j := c.judge(time.Time{}, time.Time{}, nil)
	fits := 0
	for j.charge(key) {
		fits++
	}
	if fits != maxJudgementCost/57 || !j.over {
		t.Error(fits, "checks fit")
	}
}
