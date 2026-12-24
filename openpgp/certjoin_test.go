package openpgp

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

func secretOctets(t testing.TB, list ...*Certificate) []byte {
	t.Helper()
	var b bytes.Buffer
	for _, c := range list {
		if _, err := c.WriteSecretTo(&b); err != nil {
			t.Fatal(err)
		}
	}
	return b.Bytes()
}

func ringOf(t testing.TB, data []byte) Keyring {
	t.Helper()
	ring, err := ParseCertificates(data, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	return ring
}

// sessionKeyPackets counts the recipients of a message.
func sessionKeyPackets(t testing.TB, msg []byte) (n int) {
	t.Helper()
	r := packet.NewReader(bytes.NewReader(msg))
	for {
		h, body, err := r.Next()
		if err == io.EOF {
			return n
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Tag == packet.TagPublicKeySessionKey {
			n++
		}
		if _, err := io.Copy(io.Discard, body); err != nil {
			t.Fatal(err)
		}
	}
}

// A revocation in any copy of a certificate holds, in one input or among the
// values given to a call, whichever comes first.
func TestCertificateCopies(t *testing.T) {
	for _, what := range []string{"primary key", "subkey"} {
		t.Run(what, func(t *testing.T) {
			made := newCertificate(t, Curve25519)
			signing, err := made.AddSubkey(Curve25519, UsageSign, nil)
			if err != nil {
				t.Fatal(err)
			}
			at := timeOf(signing.Public.Created + 60)
			signOpts := &SignOptions{Time: at}
			signer := []Signer{{Certificate: made, Subkey: signing}}
			var detached, attached, cleartext bytes.Buffer
			if err := SignDetached(&detached, bytes.NewReader([]byte("x")), signer, signOpts); err != nil {
				t.Fatal(err)
			}
			if err := Sign(&attached, bytes.NewReader([]byte("x")), signer, signOpts); err != nil {
				t.Fatal(err)
			}
			if err := SignCleartext(&cleartext, bytes.NewReader([]byte("x")), signer, signOpts); err != nil {
				t.Fatal(err)
			}
			old := secretOctets(t, made)
			revoke := []*Key{made.Primary}
			if what == "subkey" {
				revoke = made.Subkeys // the encryption and the signing subkey
			}
			for _, k := range revoke {
				if err := made.Revoke(k, RevocationReason{Code: 2}, nil); err != nil {
					t.Fatal(err)
				}
			}
			fresh := secretOctets(t, made)
			clean, revoked := ringOf(t, old)[0], ringOf(t, fresh)[0]
			cleanPublic, revokedPublic := publicOf(t, clean), publicOf(t, revoked)
			size := len(clean.packets)

			for name, data := range map[string][]byte{
				"clean first":   slices.Concat(old, fresh),
				"revoked first": slices.Concat(fresh, old),
				"public first":  slices.Concat(secretOctets(t, cleanPublic), secretOctets(t, revokedPublic), old),
			} {
				ring := ringOf(t, data)
				if len(ring) != 1 || !ring[0].HasSecret() || len(ring[0].Subkeys) != 2 {
					t.Fatal(name, "certificates:", len(ring))
				}
				if s := ring[0].Subkeys[1].State(at, nil); s.Valid {
					t.Error(name, "the signing subkey is valid")
				}
			}
			many := ringOf(t, slices.Concat(fresh, bytes.Repeat(old, 2000)))
			if len(many) != 1 || len(many[0].packets) != len(revoked.packets) {
				t.Fatal("many copies:", len(many), len(many[0].packets))
			}

			for name, ring := range map[string]Keyring{
				"clean first":   {cleanPublic, revokedPublic},
				"revoked first": {revokedPublic, cleanPublic},
				"many copies":   append(slices.Repeat(Keyring{cleanPublic}, 500), revokedPublic),
			} {
				opts := &EncryptOptions{Time: at}
				if _, err := EncryptBytes([]byte("x"), ring, opts); !errors.Is(err, onecrypto.ErrPolicy) {
					t.Error(name, "encrypting:", err)
				}
				if _, err := EncryptBytes([]byte("x"), nil, &EncryptOptions{Time: at, Hidden: ring}); !errors.Is(err, onecrypto.ErrPolicy) {
					t.Error(name, "encrypting to hidden recipients:", err)
				}
				verify := &VerifyOptions{Time: at, Signers: ring}
				revokers := &VerifyOptions{Time: at, Signers: ring[:1], Revokers: ring[1:]}
				for _, o := range []*VerifyOptions{verify, revokers} {
					check := func(form string, r *Result, err error) {
						if err == nil || r == nil || r.Signatures[0].Status != StatusKeyNotValid {
							t.Error(name, form, "by a revoked key:", err)
						}
					}
					r, err := VerifyDetached(bytes.NewReader(detached.Bytes()), bytes.NewReader([]byte("x")), o)
					check("detached", r, err)
					_, r, err = VerifyBytes(attached.Bytes(), o)
					check("attached", r, err)
					r, err = Verify(io.Discard, bytes.NewReader(attached.Bytes()), o)
					check("streaming", r, err)
					r, err = VerifyCleartext(io.Discard, bytes.NewReader(cleartext.Bytes()), o)
					check("cleartext", r, err)
				}
				judged := []*Key{ring[0].Subkeys[1]}
				if what == "primary key" {
					judged = append(judged, ring[0].Primary)
				}
				for _, k := range judged {
					if k.State(at, nil, ring...).Valid {
						t.Error(name, "state with the copies")
					}
				}
				if keys := ring[0].EncryptionKeys(at, nil, ring...); len(keys) != 0 {
					t.Error(name, "encryption keys with the copies")
				}
			}

			for name, pair := range map[string]Keyring{"clean first": {clean, revoked}, "revoked first": {revoked, clean}} {
				first, second := pair[0], pair[1]
				for how, s := range map[string]Signer{
					"default key":  {Certificate: first},
					"selected key": {Certificate: first, Subkey: first.Subkeys[1]},
				} {
					err := SignDetached(io.Discard, bytes.NewReader(nil), []Signer{s}, &SignOptions{Time: at, Revokers: Keyring{second}})
					// The primary key may sign when only the subkeys are revoked.
					if want := what == "primary key" || how == "selected key"; (err != nil) != want {
						t.Error(name, how, "signing:", err)
					}
				}
				err := SignDetached(io.Discard, bytes.NewReader(nil), []Signer{{Certificate: first, Subkey: first.Subkeys[1]}, {Certificate: second}}, signOpts)
				if err == nil {
					t.Error(name, "two signers of one certificate")
				}
			}
			if len(clean.packets) != size || len(cleanPublic.Primary.Signatures) != len(clean.Primary.Signatures) {
				t.Error("a certificate given was changed")
			}
			if !clean.Subkeys[1].State(at, nil).Valid {
				t.Error("the old copy alone")
			}
		})
	}
}

func TestRecipientGivenTwice(t *testing.T) {
	c, other := newCertificate(t, Curve25519), newCertificate(t, Curve25519)
	at := timeOf(other.Subkeys[0].Public.Created + 60)
	again := publicOf(t, c)
	for name, x := range map[string]struct {
		to, hidden Keyring
		want       int
	}{
		"one value":  {Keyring{c, c}, nil, 1},
		"two values": {Keyring{c, other, again}, nil, 2},
		"hidden too": {Keyring{c, other}, Keyring{again, c}, 2},
		"hidden all": {Keyring{c}, Keyring{again}, 1},
	} {
		msg, err := EncryptBytes([]byte("x"), x.to, &EncryptOptions{Time: at, Hidden: x.hidden, Signers: []Signer{{Certificate: c}}})
		if err != nil {
			t.Fatal(name, err)
		}
		if n := sessionKeyPackets(t, msg); n != x.want {
			t.Error(name, "session key packets:", n)
		}
		if out, _, err := DecryptBytes(msg, Keyring{c}, nil); err != nil || string(out) != "x" {
			t.Error(name, err)
		}
	}
}

// Copies of one secret key take one private key operation between them.
func TestSecretKeyCopies(t *testing.T) {
	c, wrong := newCertificate(t, Curve25519), newCertificate(t, Curve25519)
	at := timeOf(wrong.Subkeys[0].Public.Created + 60)
	msg, err := EncryptBytes([]byte("x"), Keyring{c}, &EncryptOptions{Time: at, HideRecipients: true})
	if err != nil {
		t.Fatal(err)
	}
	var keys Keyring
	for range 2 * maxKeyOperations {
		keys = append(keys, ringOf(t, secretOctets(t, wrong))[0])
	}
	keys = append(keys, publicOf(t, c), c)
	if out, _, err := DecryptBytes(msg, keys, nil); err != nil || string(out) != "x" {
		t.Error(err)
	}
}

// What only a later copy has is put where it belongs.
func TestCertificateCopiesGrow(t *testing.T) {
	c := newCertificate(t, Curve25519)
	old := secretOctets(t, c)
	if err := c.AddUserID("b <b@example.org>", nil); err != nil {
		t.Fatal(err)
	}
	ring := ringOf(t, slices.Concat(old, secretOctets(t, c)))
	if len(ring) != 1 || len(ring[0].UserIDs) != 2 || len(ring[0].Subkeys) != 1 {
		t.Fatal("certificates:", len(ring))
	}
	subkey := false
	for _, f := range ring[0].packets {
		switch f.Packet.Tag() {
		case packet.TagPublicSubkey, packet.TagSecretSubkey:
			subkey = true
		case packet.TagUserID:
			if subkey {
				t.Error("a user ID after a subkey")
			}
		}
	}
}
