package gnupg_test

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/gnupg"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

type party struct {
	c   *openpgp.Certificate
	key ed25519.PrivateKey
}

func newParty(t *testing.T, id string) party {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c, err := openpgp.Generate(&openpgp.GenerateOptions{UserIDs: []string{id}, PrimaryKey: key,
		Usage: openpgp.UsageSign, Time: time.Now().Add(-time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	return party{c, key}
}

// vouch returns a copy of the target with a signature of p: over the key alone
// when userID is empty, over the user ID otherwise.
func (p party) vouch(t *testing.T, target *openpgp.Certificate, userID string, extra ...packet.Subpacket) *openpgp.Certificate {
	t.Helper()
	typ := packet.SigDirectKey
	if userID != "" {
		typ = packet.SigPositiveCertification
	}
	return p.signed(t, target, userID, typ, extra...)
}

// signed is vouch with a signature of the type given.
func (p party) signed(t *testing.T, target *openpgp.Certificate, userID string, typ packet.SignatureType, extra ...packet.Subpacket) *openpgp.Certificate {
	t.Helper()
	data, err := target.Primary.Public.HashInput(nil)
	if err != nil {
		t.Fatal(err)
	}
	if userID != "" {
		data = binary.BigEndian.AppendUint32(append(data, 0xb4), uint32(len(userID)))
		data = append(data, userID...)
	}
	at := binary.BigEndian.AppendUint32(nil, uint32(time.Now().Add(-time.Minute).Unix()))
	s := &packet.Signature{Version: 4, Type: typ, Algorithm: p.c.Primary.Public.Algorithm, Hash: packet.SHA512}
	s.Hashed = append([]packet.Subpacket{
		{Type: packet.SubCreationTime, Data: at},
		{Type: packet.SubIssuerFingerprint, Data: append([]byte{4}, p.c.Fingerprint()...)},
	}, extra...)
	part, err := s.HashedPart()
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, part...)
	data = binary.BigEndian.AppendUint32(append(data, 4, 0xff), uint32(len(part)))
	d := sha512.Sum512(data)
	s.HashPrefix = [2]byte{d[0], d[1]}
	sig, err := p.key.Sign(nil, d[:], crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	if s.Algorithm == packet.Ed25519 {
		s.Raw = sig
	} else {
		s.MPIs = []packet.MPI{{Bits: 256, Bytes: sig[:32]}, {Bits: 256, Bytes: sig[32:]}}
	}
	var b bytes.Buffer
	if _, err := target.WriteTo(&b); err != nil {
		t.Fatal(err)
	}
	list, err := packet.Parse(b.Bytes(), policy.Limits{}.WithDefaults())
	if err != nil {
		t.Fatal(err)
	}
	// After the key, or after the user ID.
	var out []byte
	for i, f := range list {
		if out, err = packet.AppendPacket(out, f.Packet); err != nil {
			t.Fatal(err)
		}
		u, isID := f.Packet.(*packet.UserID)
		if userID == "" && i == 0 || isID && string(u.ID) == userID {
			if out, err = packet.AppendPacket(out, s); err != nil {
				t.Fatal(err)
			}
		}
	}
	ring, err := openpgp.ParseCertificates(out, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	return ring[0]
}

// A direct key signature is about a key, not about who holds it: whatever it
// delegates, it vouches for none of the names the key gives itself.
func TestDirectKeyVouchesForNoName(t *testing.T) {
	const president = "President <president@example.org>"
	root := newParty(t, "Root <root@example.org>")
	ca := newParty(t, "CA <ca@example.org>")
	if err := ca.c.AddUserID(president, &openpgp.EditOptions{Key: ca.key}); err != nil {
		t.Fatal(err)
	}
	member := newParty(t, "Member <member@example.org>")
	delegation := []packet.Subpacket{
		{Type: packet.SubTrust, Critical: true, Data: []byte{1, 120}},
		{Type: packet.SubRegularExpression, Critical: true, Data: []byte("<[^>]+[@.]example\\.org>$\x00")},
	}
	for name, extra := range map[string][]packet.Subpacket{"plain": nil, "scoped delegation": delegation} {
		signed := root.vouch(t, ca.c, "", extra...)
		certified := ca.vouch(t, member.c, "Member <member@example.org>")
		n, err := gnupg.NewNetwork(openpgp.Keyring{root.c, signed, certified}, nil)
		if err != nil {
			t.Fatal(err)
		}
		roots := [][]byte{root.c.Fingerprint()}
		for _, id := range []string{president, "CA <ca@example.org>"} {
			a, err := n.Authenticate(roots, ca.c.Fingerprint(), id, 0)
			if err != nil || a.Amount != 0 {
				t.Error(name, id, a, err)
			}
		}
		// The delegation itself still holds.
		a, err := n.Authenticate(roots, member.c.Fingerprint(), "Member <member@example.org>", 0)
		if err != nil || a.Authenticated != (extra != nil) {
			t.Error(name, "member", a, err)
		}
	}
	// The scope limits what the target certifies, not the certification that
	// carries it: a trust signature over a name vouches for it (RFC 9580
	// 5.2.3.22).
	signed := root.vouch(t, ca.c, president, delegation...)
	n, err := gnupg.NewNetwork(openpgp.Keyring{root.c, signed}, nil)
	if err != nil {
		t.Fatal(err)
	}
	a, err := n.Authenticate([][]byte{root.c.Fingerprint()}, ca.c.Fingerprint(), president, 0)
	if err != nil || !a.Authenticated {
		t.Error("the certified name", a, err)
	}
}
