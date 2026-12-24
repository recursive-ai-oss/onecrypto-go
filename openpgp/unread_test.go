package openpgp

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

// designatedRevocation returns a certificate, the certificate of its
// designated revoker, and the first one revoked by the revoker, with the
// designation in a direct key signature or on the user ID.
func designatedRevocation(t *testing.T, onUserID bool) (clean, revoker, revoked *Certificate) {
	t.Helper()
	victim, revoker := newCertificate(t, Curve25519Legacy), newCertificate(t, Curve25519Legacy)
	if err := victim.AddUserID("d <d@example.org>", nil); err != nil {
		t.Fatal(err)
	}
	clean = publicOf(t, victim)
	e, err := victim.edit(nil)
	if err != nil {
		t.Fatal(err)
	}
	typ, u, at := packet.SigDirectKey, (*UserID)(nil), 1
	if onUserID {
		typ, u, at = packet.SigPositiveCertification, clean.UserIDs[1], userIndex(clean, clean.UserIDs[1].ID)+1
	}
	designation, err := e.selfSign(typ, nil, u, naming(revoker))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := revoker.edit(nil)
	if err != nil {
		t.Fatal(err)
	}
	signer.c = clean
	revocation, err := signer.signature(signer.key, packet.SigKeyRevocation, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	list := slices.Insert(slices.Clone(clean.packets), at, &packet.Framed{Packet: designation})
	list = slices.Insert(list, 1, &packet.Framed{Packet: revocation})
	return clean, revoker, parsed(t, list)
}

func naming(revoker *Certificate) packet.Subpacket {
	data := append([]byte{0x80, byte(revoker.Primary.Algorithm())}, revoker.Fingerprint()...)
	return packet.Subpacket{Type: packet.SubRevocationKey, Data: data}
}

// badDesignations are direct key signatures in the holder's name that name a
// revoker and do not check. Without a creation time no search for the
// signature in force looks at them.
func badDesignations(c, revoker *Certificate, n int) (out []*packet.Framed) {
	for i := range n {
		out = append(out, &packet.Framed{Packet: &packet.Signature{Version: 4, Type: packet.SigDirectKey,
			Algorithm: c.Primary.Public.Algorithm, Hash: packet.SHA256, Hashed: []packet.Subpacket{naming(revoker)},
			HashPrefix: [2]byte{byte(i), byte(i >> 8)}, MPIs: []packet.MPI{packet.NewMPI([]byte{1}), packet.NewMPI([]byte{1})}}})
	}
	return out
}

// A designation left unread for a bound leaves a mark: the revocation holds
// where the revoker's key is at hand, and is reported where it is not.
func TestUnreadDesignation(t *testing.T) {
	for _, onUserID := range []bool{false, true} {
		clean, revoker, revoked := designatedRevocation(t, onUserID)
		at := timeOf(clean.Primary.Public.Created + 60)
		if s := revoked.Primary.State(at, nil, revoker); !s.Revoked {
			t.Fatalf("setup: %+v", s)
		}
		hostile := slices.Concat(clean.packets[:1], badDesignations(clean, revoker, maxSelfChecks))
		var bogus []*packet.Framed
		for i := range maxUserIDs {
			bogus = append(bogus, &packet.Framed{Packet: &packet.UserID{ID: []byte{byte(i), 'x'}}})
		}
		orders := map[string][]*packet.Framed{
			"appended":  slices.Concat(revoked.packets, hostile),
			"prepended": slices.Concat(hostile, clean.packets[1:], revoked.packets),
		}
		if onUserID {
			second := userIndex(revoked, "d <d@example.org>")
			orders["behind many user IDs"] = slices.Concat(revoked.packets[:second], bogus, revoked.packets[second:])
		}
		for order, packets := range orders {
			c := parsed(t, packets)
			if s := c.Primary.State(at, nil, revoker); s.Valid || !s.Revoked {
				t.Errorf("user ID %v, %s, revoker given: %+v", onUserID, order, s)
			}
			if s := c.Primary.State(at, nil); !s.Revoked && !s.UncheckedRevocation && s.Valid {
				t.Errorf("user ID %v, %s, revoker not given: %+v", onUserID, order, s)
			}
		}
	}
}

// revokedSubkey returns a certificate with a signing subkey, a public copy
// made before and one made after the subkey at index i was revoked.
func revokedSubkey(t *testing.T, i int) (current, secretClean, clean, revoked *Certificate) {
	t.Helper()
	current = newCertificate(t, Curve25519)
	if _, err := current.AddSubkey(Curve25519, UsageSign, nil); err != nil {
		t.Fatal(err)
	}
	clean, secretClean = publicOf(t, current), ringOf(t, secretOctets(t, current))[0]
	if err := current.Revoke(current.Subkeys[i], RevocationReason{Code: 2}, nil); err != nil {
		t.Fatal(err)
	}
	return current, secretClean, clean, publicOf(t, current)
}

// Keys given to sign with count for the recipients.
func TestSignerCopyRevokesRecipient(t *testing.T) {
	current, secretClean, clean, revoked := revokedSubkey(t, 0)
	at := timeOf(current.Subkeys[1].Public.Created + 60)
	for name, x := range map[string]struct {
		to   *Certificate
		opts EncryptOptions
	}{
		"signer revokes":         {clean, EncryptOptions{Signers: []Signer{{Certificate: current}}}},
		"recipient revokes":      {revoked, EncryptOptions{Signers: []Signer{{Certificate: secretClean}}}},
		"signer's revokers":      {clean, EncryptOptions{Sign: SignOptions{Revokers: Keyring{revoked}}}},
		"hidden, signer revokes": {nil, EncryptOptions{Hidden: Keyring{clean}, Signers: []Signer{{Certificate: current}}}},
	} {
		x.opts.Time = at
		var to Keyring
		if x.to != nil {
			to = Keyring{x.to}
		}
		if _, err := EncryptBytes([]byte("x"), to, &x.opts); !errors.Is(err, onecrypto.ErrPolicy) {
			t.Error(name, err)
		}
	}
	for _, signers := range [][]Signer{
		{{Certificate: current}, {Certificate: secretClean}},
		{{Certificate: secretClean}, {Certificate: current}},
	} {
		if _, err := MICAlg(&SignOptions{Time: at}, signers...); err != nil {
			t.Error("micalg with the subkey that is left:", err)
		}
	}
}

// A decryption key's certificate counts against a signature inside, and its
// revoked keys still decrypt.
func TestDecryptionKeyCopyRevokesSigner(t *testing.T) {
	for _, i := range []int{0, 1} { // the encryption subkey, the signing subkey
		current, secretClean, clean, _ := revokedSubkey(t, i)
		var msg bytes.Buffer
		// Signed with a copy that does not know of the revocation.
		if err := Encrypt(&msg, strings.NewReader("x"), Keyring{clean}, &EncryptOptions{Signers: []Signer{{Certificate: secretClean}}}); err != nil {
			t.Fatal(err)
		}
		opts := &DecryptOptions{Verify: &VerifyOptions{Signers: Keyring{clean}}}
		r, err := Decrypt(io.Discard, bytes.NewReader(msg.Bytes()), Keyring{current}, opts)
		switch {
		case i == 0 && err != nil:
			t.Error("a revoked subkey no longer decrypts:", err)
		case i == 1 && (err == nil || r == nil || r.Signatures[0].Status != StatusKeyNotValid):
			t.Error("signature by a subkey the decryption key revokes:", err)
		}
		if len(opts.Verify.Revokers) != 0 {
			t.Error("the options were changed")
		}
	}
}

func keyBlock(t *testing.T, typ string, list ...[]*packet.Framed) string {
	t.Helper()
	var b bytes.Buffer
	w, err := packet.NewArmorWriter(&b, typ, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(packetOctets(t, list...)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestSeveralKeyBlocks(t *testing.T) {
	_, _, clean, revoked := revokedSubkey(t, 0)
	at := timeOf(clean.Subkeys[1].Public.Created + 60)
	old := keyBlock(t, packet.ArmorPublicKey, clean.packets)
	fresh := keyBlock(t, packet.ArmorPublicKey, revoked.packets)
	for name, text := range map[string]string{
		"clean first":   old + fresh,
		"revoked first": fresh + old,
		"text around":   "see below\n\n" + old + "\n-- \nand the newer one:\n" + fresh + "bye\n",
		"private label": old + keyBlock(t, packet.ArmorPrivateKey, revoked.packets),
		"byte order":    old + "\ufeff" + fresh,
		"CRLF":          strings.ReplaceAll(old+fresh, "\n", "\r\n"),
	} {
		ring, err := ReadCertificates(strings.NewReader(text), policy.Limits{})
		if err != nil || len(ring) != 1 || len(ring[0].EncryptionKeys(at, nil)) != 0 {
			t.Error(name, len(ring), err)
		}
	}
	// Another key in a second block is read too.
	other := publicOf(t, newCertificate(t, Curve25519))
	if ring, err := ParseCertificates([]byte(old+keyBlock(t, packet.ArmorPublicKey, other.packets)), policy.Limits{}); err != nil || len(ring) != 2 {
		t.Error("two keys:", len(ring), err)
	}
	revocation := revoked.packets[slices.IndexFunc(revoked.packets, func(f *packet.Framed) bool {
		s, ok := f.Packet.(*packet.Signature)
		return ok && s.Type == packet.SigSubkeyRevocation
	})]
	for name, text := range map[string]string{
		"a signature alone": old + keyBlock(t, packet.ArmorPublicKey, []*packet.Framed{revocation}),
		"an empty block":    old + keyBlock(t, packet.ArmorPublicKey),
		"a broken block":    old + fresh[:len(fresh)/2],
	} {
		if _, err := ParseCertificates([]byte(text), policy.Limits{}); !errors.Is(err, onecrypto.ErrFormat) {
			t.Error(name, err)
		}
	}
	// The limit holds for all blocks together, and for the text around them.
	size := len(packetOctets(t, clean.packets))
	for name, text := range map[string]string{
		"two blocks":    old + old,
		"endless text":  old + strings.Repeat("text\n", 1<<19),
		"text in front": strings.Repeat("text\n", 1<<19) + old,
	} {
		if _, err := ParseCertificates([]byte(text), policy.Limits{MaxContentSize: int64(size + 10)}); !errors.Is(err, onecrypto.ErrLimit) {
			t.Error(name, err)
		}
	}
}

func TestRevocationInASecondBlock(t *testing.T) {
	c := newCertificate(t, Curve25519)
	revocation, err := c.RevocationSignature(RevocationReason{}, &EditOptions{Time: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if revocation[0]&0x80 != 0 {
		packets, err := packet.Parse(revocation, policy.Limits{}.WithDefaults())
		if err != nil {
			t.Fatal(err)
		}
		revocation = []byte(keyBlock(t, packet.ArmorPublicKey, packets))
	}
	if err := c.AddRevocation(slices.Concat(revocation, revocation)); !errors.Is(err, onecrypto.ErrFormat) {
		t.Error("a second block:", err)
	}
	if err := c.AddRevocation(slices.Concat([]byte("text\n"), revocation, []byte("more text\n"))); err != nil {
		t.Error("text around one block:", err)
	}
}

// A lookup answer that has secret data in it still gives the public key.
func TestLookupResponseWithSecret(t *testing.T) {
	c := newCertificate(t, Curve25519)
	ring, err := ReadLookupResponse(secretOctets(t, c), nil)
	if err != nil || len(ring) != 1 || ring[0].HasSecret() || !bytes.Equal(ring[0].Fingerprint(), c.Fingerprint()) {
		t.Error(len(ring), err)
	}
}
