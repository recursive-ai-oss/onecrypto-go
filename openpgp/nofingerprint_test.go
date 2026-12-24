package openpgp

import (
	"slices"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

// tooLong is a version 4 key of an unknown algorithm with more material than a
// fingerprint covers (RFC 9580 5.5.4: its length takes two octets).
func tooLong(subkey bool, fill byte) *packet.Framed {
	raw := make([]byte, 70000)
	raw[0] = fill
	return &packet.Framed{Packet: &packet.PublicKey{Subkey: subkey, Version: 4, Created: 1, Algorithm: 100, Raw: raw}}
}

// revokedWithLongKey is a certificate that names a revoker, carries that
// revoker's revocation and a subkey without a fingerprint, and a message it
// signed before.
func revokedWithLongKey(t testing.TB) (cert, msg []byte) {
	t.Helper()
	victim, revoker := newCertificate(t, Curve25519Legacy), newCertificate(t, Curve25519Legacy)
	msg, err := SignBytes([]byte("x"), []Signer{{Certificate: victim}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	e, err := victim.edit(nil)
	if err != nil {
		t.Fatal(err)
	}
	public := publicOf(t, victim)
	designation, err := e.selfSign(packet.SigDirectKey, nil, nil, naming(revoker))
	if err != nil {
		t.Fatal(err)
	}
	r, err := revoker.edit(nil)
	if err != nil {
		t.Fatal(err)
	}
	r.c = public
	revocation, err := r.signature(r.key, packet.SigKeyRevocation, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	list := slices.Insert(slices.Clone(public.packets), 1, &packet.Framed{Packet: revocation}, &packet.Framed{Packet: designation})
	return packetOctets(t, list, []*packet.Framed{tooLong(true, 1)}), msg
}

// A key too long to have a fingerprint is left out: it names nothing, and two
// of them are not the same key.
func TestKeyWithoutFingerprint(t *testing.T) {
	data, msg := revokedWithLongKey(t)
	ring, err := ParseCertificates(data, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	// The revoker's certificate is not given, which the signature reports.
	_, r, err := VerifyBytes(msg, &VerifyOptions{Signers: ring})
	if err != nil || !r.Signatures[0].UncheckedRevocation {
		t.Error(err)
	}
	for _, k := range ring[0].Keys() {
		if len(k.Fingerprint()) == 0 {
			t.Error("a key without a fingerprint was read")
		}
	}

	// As primary keys, they would make two certificates one.
	c := publicOf(t, newCertificate(t, Curve25519))
	var list []*packet.Framed
	for i, name := range []string{"one", "two"} {
		list = append(list, tooLong(false, byte(i)), &packet.Framed{Packet: &packet.UserID{ID: []byte(name)}})
	}
	ring, err = ParseCertificates(packetOctets(t, list, c.packets), policy.Limits{})
	if err != nil || len(ring) != 1 || len(ring[0].UserIDs) != 1 {
		t.Fatal(len(ring), err)
	}
	if _, err := ParseCertificates(packetOctets(t, list), policy.Limits{}); err == nil {
		t.Error("a certificate without a fingerprint was read")
	}
}

// The searches by fingerprint pass over a key that has none, however it came
// to be there.
func TestRevokerSearchWithoutFingerprint(t *testing.T) {
	c := publicOf(t, newCertificate(t, Curve25519))
	c.Subkeys = append(c.Subkeys, &Key{Public: tooLong(true, 1).Packet.(*packet.PublicKey)})
	j := c.judge(time.Time{}, time.Time{}, nil)
	j.revokers = Keyring{c}
	if n := len(j.givenKeys()); n != 4 {
		t.Error(n, "names")
	}
	if issuedBy(c.Primary.Signatures[0], nil) {
		t.Error("a signature issued by a key without a fingerprint")
	}
}

// Junk past what is looked for may leave the user ID that describes the key
// unjudged: an older one does not then stand in for it.
func TestUnjudgedPrimaryUserID(t *testing.T) {
	made := time.Now().Add(-time.Hour)
	c, err := Generate(&GenerateOptions{Version: 4, Type: Curve25519Legacy, UserIDs: []string{"old"}, Time: made})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.AddUserID("new", &EditOptions{Time: made.Add(time.Minute), Primary: true}); err != nil {
		t.Fatal(err)
	}
	public := publicOf(t, c)
	n := userIndex(public, "new") + 1
	junk := unsound(public.UserIDs[1].Signatures[0], packet.SigCertificationRevocation, maxMergeChecks+maxSelfChecks+1)
	hostile := parsed(t, slices.Concat(public.packets[:n], junk, public.packets[n:]))
	if s := hostile.Primary.State(time.Time{}, nil); s.Valid || s.Revoked || !s.LimitReached {
		t.Errorf("%+v", s)
	}
	if s := hostile.UserIDState(hostile.UserIDs[1], time.Time{}, nil); !s.LimitReached {
		t.Errorf("new: %+v", s)
	}

	// On an older user ID the same takes nothing from the key.
	n = userIndex(public, "old") + 1
	junk = unsound(public.UserIDs[0].Signatures[0], packet.SigCertificationRevocation, maxMergeChecks+maxSelfChecks+1)
	harmless := parsed(t, slices.Concat(public.packets[:n], junk, public.packets[n:]))
	if s := harmless.Primary.State(time.Time{}, nil); !s.Valid {
		t.Errorf("junk on the older user ID: %+v", s)
	}
}
