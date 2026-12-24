package openpgp

import (
	"bytes"
	"errors"
	"math/big"
	"slices"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

// component returns the packets of one subkey or user ID of c, its signatures
// included.
func componentAt(c *Certificate, i int) []*packet.Framed {
	end := i + 1
	for end < len(c.packets) && c.packets[end].Packet.Tag() == packet.TagSignature {
		end++
	}
	return slices.Clone(c.packets[i:end])
}

func userIndex(c *Certificate, id string) int {
	return slices.IndexFunc(c.packets, func(f *packet.Framed) bool {
		u, ok := f.Packet.(*packet.UserID)
		return ok && string(u.ID) == id
	})
}

// A revocation on one copy of a subkey holds for the key, whatever another
// copy leaves out.
func TestSubkeyCopies(t *testing.T) {
	made := newCertificate(t, Curve25519)
	clean := publicOf(t, made)
	if err := made.Revoke(made.Subkeys[0], RevocationReason{Code: 2}, nil); err != nil {
		t.Fatal(err)
	}
	revoked := publicOf(t, made)
	at := timeOf(made.Subkeys[0].Public.Created + 60)
	copyOf := func(c *Certificate) []*packet.Framed { return componentAt(c, subkeyIndex(c, c.Subkeys[0])) }
	for name, packets := range map[string][]*packet.Framed{
		"revoked first": slices.Concat(revoked.packets, copyOf(clean)),
		"clean first":   slices.Concat(clean.packets, copyOf(revoked)),
		"many copies":   slices.Concat(revoked.packets, slices.Repeat(copyOf(clean), 3*maxSelfChecks)),
	} {
		c := parsed(t, packets)
		if len(c.Subkeys) != 1 || len(c.Subkeys[0].Signatures) != 2 {
			t.Fatal(name, len(c.Subkeys), "subkeys")
		}
		if s := c.Subkeys[0].State(at, nil); s.Valid || !s.Revoked {
			t.Errorf("%s: %+v", name, s)
		}
		if _, err := EncryptBytes([]byte("x"), Keyring{c}, &EncryptOptions{Time: at}); !errors.Is(err, onecrypto.ErrPolicy) {
			t.Error(name, "encrypting:", err)
		}
		var written bytes.Buffer
		if _, err := c.WriteTo(&written); err != nil {
			t.Fatal(err)
		}
		again, err := ParseCertificates(written.Bytes(), policy.Limits{})
		if err != nil || len(again[0].Subkeys) != 1 || !again[0].Subkeys[0].State(at, nil).Revoked {
			t.Error(name, "written and read again:", err)
		}
		// A second copy of the certificate in a keyring is joined to the first.
		ring, err := ParseCertificates(packetOctets(t, packets, clean.packets), policy.Limits{})
		if err != nil || len(ring) != 1 || len(ring[0].Subkeys) != 1 || !ring[0].Subkeys[0].State(at, nil).Revoked {
			t.Error(name, "keyring:", err)
		}
	}
}

func TestSecretSubkeyCopies(t *testing.T) {
	c := newCertificate(t, Curve25519)
	i := subkeyIndex(publicOf(t, c), c.Subkeys[0])
	secret := componentAt(c, i)
	public := componentAt(publicOf(t, c), i)
	at := timeOf(c.Subkeys[0].Public.Created + 60)
	msg, err := EncryptBytes([]byte("x"), Keyring{c}, &EncryptOptions{Time: at})
	if err != nil {
		t.Fatal(err)
	}
	for _, copies := range [][]*packet.Framed{slices.Concat(public, secret), slices.Concat(secret, public)} {
		both := parsed(t, slices.Concat(c.packets[:i], copies))
		if len(both.Subkeys) != 1 || both.Subkeys[0].Secret == nil {
			t.Fatal("the secret key is lost")
		}
		if out, _, err := DecryptBytes(msg, Keyring{both}, nil); err != nil || string(out) != "x" {
			t.Fatal(err)
		}
	}
}

func TestUserIDCopies(t *testing.T) {
	const other = "b <b@example.org>"
	made := newCertificate(t, Curve25519)
	if err := made.AddUserID(other, nil); err != nil {
		t.Fatal(err)
	}
	clean := publicOf(t, made)
	if err := made.RevokeUserID(other, RevocationReason{Code: 32}, nil); err != nil {
		t.Fatal(err)
	}
	revoked := publicOf(t, made)
	at := time.Now().Add(time.Minute)
	for name, packets := range map[string][]*packet.Framed{
		"revoked first": slices.Concat(revoked.packets, componentAt(clean, userIndex(clean, other))),
		"clean first":   slices.Concat(clean.packets, componentAt(revoked, userIndex(revoked, other))),
	} {
		c := parsed(t, packets)
		if len(c.UserIDs) != 2 {
			t.Fatal(name, len(c.UserIDs), "user IDs")
		}
		if s := c.UserIDState(c.UserIDs[1], at, nil); s.Signature != nil || !s.Revoked {
			t.Errorf("%s: %+v", name, s)
		}
	}

	attribute := []*packet.Framed{{Packet: &packet.UserAttribute{Subpackets: []packet.Attribute{{Type: 100, LengthOctets: 1, Data: []byte("x")}}}}}
	if c := parsed(t, slices.Concat(clean.packets, attribute, attribute)); len(c.UserIDs) != 3 {
		t.Error("attributes:", len(c.UserIDs))
	}
}

// Verification takes the key from whichever copy a signature names, and judges
// it by all of them.
func TestSigningSubkeyCopies(t *testing.T) {
	made := newCertificate(t, Curve25519)
	signing, err := made.AddSubkey(Curve25519, UsageSign, nil)
	if err != nil {
		t.Fatal(err)
	}
	var sig bytes.Buffer
	if err := SignDetached(&sig, bytes.NewReader([]byte("x")), []Signer{{Certificate: made, Subkey: signing}}, nil); err != nil {
		t.Fatal(err)
	}
	clean := publicOf(t, made)
	if err := made.Revoke(made.Subkeys[1], RevocationReason{Code: 2}, nil); err != nil {
		t.Fatal(err)
	}
	revoked := publicOf(t, made)
	copyOf := func(c *Certificate) []*packet.Framed { return componentAt(c, subkeyIndex(c, c.Subkeys[1])) }
	for _, packets := range [][]*packet.Framed{
		slices.Concat(revoked.packets, copyOf(clean)),
		slices.Concat(clean.packets, copyOf(revoked)),
	} {
		r, err := VerifyDetached(bytes.NewReader(sig.Bytes()), bytes.NewReader([]byte("x")), &VerifyOptions{Signers: Keyring{parsed(t, packets)}})
		if err == nil || r.Signatures[0].Status != StatusKeyNotValid {
			t.Error("signature by a revoked subkey:", err)
		}
	}
}

// A designated revocation that cannot be checked is reported, not passed over.
func TestUncheckableRevoker(t *testing.T) {
	large := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 16384), big.NewInt(1))
	for name, rk := range map[string]*packet.PublicKey{
		"large RSA":     {Version: 4, Algorithm: packet.RSA, MPIs: []packet.MPI{packet.NewMPI(large.Bytes()), packet.NewMPI([]byte{1, 0, 1})}},
		"unknown curve": {Version: 4, Algorithm: packet.ECDSA, Curve: []byte{0x2b, 1, 2, 3}, MPIs: []packet.MPI{packet.NewMPI([]byte{4, 1, 2})}},
	} {
		victim := newCertificate(t, Curve25519Legacy)
		created := victim.Primary.Public.Created
		rk.Created = created
		revoker := &Certificate{Primary: &Key{Public: rk}}
		revoker.Primary.cert = revoker
		e, err := victim.edit(nil)
		if err != nil {
			t.Fatal(err)
		}
		named := append([]byte{0x80, byte(rk.Algorithm)}, rk.Fingerprint()...)
		d, err := e.selfSign(packet.SigDirectKey, nil, nil, subpacket(packet.SubRevocationKey, false, named...))
		if err != nil {
			t.Fatal(err)
		}
		put(e.componentOf(victim.Primary), d, nil)
		if err := e.apply(); err != nil {
			t.Fatal(err)
		}
		s := &packet.Signature{Version: 4, Type: packet.SigKeyRevocation, Algorithm: rk.Algorithm, Hash: packet.SHA256,
			Hashed: []packet.Subpacket{
				subpacket(packet.SubCreationTime, false, byte(created>>24), byte(created>>16), byte(created>>8), byte(created)),
				subpacket(packet.SubIssuerFingerprint, false, append([]byte{4}, rk.Fingerprint()...)...)},
			MPIs: []packet.MPI{packet.NewMPI([]byte{1})}}
		if rk.Algorithm == packet.ECDSA {
			s.MPIs = append(s.MPIs, packet.NewMPI([]byte{1}))
		}
		h, err := newDigest(s)
		if err != nil {
			t.Fatal(err)
		}
		data, err := signedKey(victim.Primary, s, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		h.Write(data)
		if err := trailer(h, s, nil); err != nil {
			t.Fatal(err)
		}
		copy(s.HashPrefix[:], h.Sum(nil))
		p := publicOf(t, victim)
		c := parsed(t, slices.Concat(p.packets[:1], []*packet.Framed{{Packet: s}}, p.packets[1:]))
		if st := c.Primary.State(timeOf(created+60), nil, revoker); !st.UncheckedRevocation {
			t.Errorf("%s: %+v", name, st)
		}
	}
}

// A check that failed is remembered and counts the same the next time.
func TestFailedCheckMemo(t *testing.T) {
	c := publicOf(t, newCertificate(t, Curve25519))
	sub := c.Subkeys[0]
	good := sub.Signatures[0]
	var junk []*packet.Framed
	for i := range 5 {
		bad := *good
		bad.Raw = bytes.Clone(good.Raw)
		bad.Raw[i] ^= 1
		junk = append(junk, &packet.Framed{Packet: &bad})
	}
	i := subkeyIndex(c, sub)
	d := parsed(t, slices.Concat(c.packets[:i+1], junk, c.packets[i+1:]))
	at := timeOf(sub.Public.Created + 60)
	var cost, failed int
	for n := range 3 {
		j := d.judge(at, at, nil)
		primary, _ := j.primary()
		if s := j.subkey(d.Subkeys[0], primary); !s.Valid {
			t.Fatal(n, s.Reason)
		}
		if n == 0 {
			cost, failed = j.cost, j.failed
		}
		if j.cost != cost || j.failed != failed || failed != len(junk) || len(d.Primary.memo.bad) != len(junk) {
			t.Fatal(n, j.cost, j.failed, len(d.Primary.memo.bad))
		}
	}
}
