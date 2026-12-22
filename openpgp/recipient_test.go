package openpgp

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/openpgp/packet"
)

// newCertificate makes a version 6 certificate, or a version 4 one for the
// legacy type.
func newCertificate(t testing.TB, typ KeyType) *Certificate {
	t.Helper()
	version := 6
	if typ == Curve25519Legacy {
		version = 4
	}
	c, err := Generate(&GenerateOptions{Version: version, Type: typ, UserIDs: []string{"a <a@example.org>"}})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// seal encrypts the packets of a message as they are.
func seal(t testing.TB, inner []byte, to *Certificate) []byte {
	t.Helper()
	o := encryptOptions(nil)
	r, err := newRecipient(to, false, &o)
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	rand.Read(key)
	p, err := r.sessionPacket(packet.AES256, key, false, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	head, err := packet.AppendPacket(nil, p)
	if err != nil {
		t.Fatal(err)
	}
	b := bytes.NewBuffer(head)
	data, encrypted, err := encryptedData(b, FormatSEIPD1, packet.AES256, 0, key, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := data.Write(inner); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(data.Close(), encrypted.Close()); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// A signature that names its recipients must not count when the signed message
// is passed on to someone else (RFC 9580 5.2.3.36 and 13.12).
func TestIntendedRecipients(t *testing.T) {
	for _, typ := range []KeyType{Curve25519Legacy, Curve25519} {
		alice, bob, carol := newCertificate(t, typ), newCertificate(t, typ), newCertificate(t, typ)
		verify := &VerifyOptions{Certificates: Keyring{alice}}
		signers := []Signer{{Certificate: alice}}
		msg, err := EncryptBytes([]byte("I agree"), Keyring{bob}, &EncryptOptions{Signers: signers})
		if err != nil {
			t.Fatal(err)
		}
		_, r, err := DecryptBytes(msg, Keyring{bob}, &DecryptOptions{Verify: verify, ExportSessionKey: true})
		if err != nil || !bytes.Equal(r.EncryptedTo, bob.Fingerprint()) || !bytes.Equal(r.SessionKey.EncryptedTo, bob.Fingerprint()) {
			t.Fatalf("%v: %v", typ, err)
		}
		sub := r.Signatures[0].Packet.Hashed
		last := sub[len(sub)-1]
		if last.Type != packet.SubIntendedRecipient || last.Critical != (typ == Curve25519) ||
			!bytes.Equal(last.Data[1:], bob.Fingerprint()) {
			t.Fatalf("%v: subpacket %d, critical %v", typ, last.Type, last.Critical)
		}

		// The cached session key, with and without what it was for.
		if _, _, err := DecryptBytes(msg, nil, &DecryptOptions{SessionKey: r.SessionKey, Verify: verify}); err != nil {
			t.Errorf("%v: session key: %v", typ, err)
		}
		bare := &SessionKey{Cipher: r.SessionKey.Cipher, Key: r.SessionKey.Key}
		if _, _, err := DecryptBytes(msg, nil, &DecryptOptions{SessionKey: bare, Verify: verify}); !errors.Is(err, onecrypto.ErrPolicy) {
			t.Errorf("%v: session key alone: %v", typ, err)
		}
		said := *verify
		said.EncryptedTo = bob.Fingerprint()
		if _, _, err := DecryptBytes(msg, nil, &DecryptOptions{SessionKey: bare, Verify: &said}); err != nil {
			t.Errorf("%v: told by the options: %v", typ, err)
		}

		// The signed message itself, forwarded.
		opts := SignOptions{intended: [][]byte{append([]byte{bob.Primary.Public.Version}, bob.Fingerprint()...)}}
		signed, err := SignBytes([]byte("I agree"), signers, &opts)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := VerifyBytes(signed, verify); !errors.Is(err, onecrypto.ErrPolicy) {
			t.Errorf("%v: in the clear: %v", typ, err)
		}
		if _, _, err := VerifyBytes(signed, &said); err != nil {
			t.Errorf("%v: decrypted earlier: %v", typ, err)
		}
		other := said
		other.EncryptedTo = carol.Fingerprint()
		if _, _, err := VerifyBytes(signed, &other); !errors.Is(err, onecrypto.ErrPolicy) {
			t.Errorf("%v: other recipient: %v", typ, err)
		}
		// Carol's key decides, whatever the options claim.
		forwarded := seal(t, signed, carol)
		if _, _, err := DecryptBytes(forwarded, Keyring{carol}, &DecryptOptions{Verify: &said}); !errors.Is(err, onecrypto.ErrPolicy) {
			t.Errorf("%v: forwarded: %v", typ, err)
		}
		if _, _, err := DecryptBytes(seal(t, signed, bob), Keyring{bob}, &DecryptOptions{Verify: verify}); err != nil {
			t.Errorf("%v: sealed to Bob: %v", typ, err)
		}

		// Nobody is named where some way in is not.
		for name, o := range map[string]*EncryptOptions{
			"hidden":   {Signers: signers, Hidden: Keyring{carol}},
			"all":      {Signers: signers, HideRecipients: true},
			"password": {Signers: signers, Passwords: [][]byte{[]byte("pw")}},
			"off":      {Signers: signers, NoIntendedRecipients: true},
		} {
			msg, err := EncryptBytes([]byte("I agree"), Keyring{bob}, o)
			if err != nil {
				t.Fatal(err)
			}
			_, r, err := DecryptBytes(msg, Keyring{bob}, &DecryptOptions{Verify: verify})
			if err != nil {
				t.Fatal(name, err)
			}
			for _, p := range r.Signatures[0].Packet.Hashed {
				if p.Type == packet.SubIntendedRecipient {
					t.Error(name, "a recipient is named")
				}
			}
		}
	}
}
