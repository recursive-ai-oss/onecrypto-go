package openpgp_test

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/packet"
)

func ExampleGenerate_postQuantum() {
	c, err := openpgp.Generate(&openpgp.GenerateOptions{
		UserIDs: []string{"Ada <ada@example.org>"}, Type: openpgp.MLDSA65Ed25519})
	if err != nil {
		log.Fatal(err)
	}
	for _, k := range c.Keys() {
		fmt.Println(k.Public.Version, k.Public.Algorithm == packet.MLDSA65Ed25519,
			k.Public.Algorithm == packet.MLKEM768X25519)
	}
	// Output:
	// 6 true false
	// 6 false true
}

func pqRing(t testing.TB, name string) openpgp.Keyring {
	t.Helper()
	return certificates("pq/" + name)
}

// flip returns b with one bit of the octet i from the end changed.
func flip(b []byte, i int) []byte {
	b = bytes.Clone(b)
	b[len(b)-1-i] ^= 1
	return b
}

// The samples of RFC 9980, appendix A.
func TestRFC9980Messages(t *testing.T) {
	for _, s := range []struct{ message, key string }{
		{"a13", "a1"}, {"a23", "a2"}, {"a24", "a2"}, {"a33", "a3"}, {"a43", "a4"}, {"a53", "a5"},
	} {
		keys := pqRing(t, s.key+".sec.asc")
		plain, _, err := openpgp.DecryptBytes(load("pq/"+s.message+".asc"), keys,
			&openpgp.DecryptOptions{Verify: &openpgp.VerifyOptions{Certificates: pqRing(t, s.key+".pub.asc")}})
		if err != nil || !bytes.Equal(plain, load("pq/content")) {
			t.Errorf("%s: %q, %v", s.message, plain, err)
		}
	}
}

func TestRFC9980Signatures(t *testing.T) {
	content := load("pq/content")
	for _, s := range []struct{ signature, key string }{
		{"a34", "a3"}, {"a44", "a4"}, {"a54", "a5"}, {"a63", "a6"}, {"a73", "a7"},
	} {
		opts := &openpgp.VerifyOptions{Certificates: pqRing(t, s.key+".pub.asc")}
		signature := load("pq/" + s.signature + ".sig")
		if _, err := openpgp.VerifyDetached(bytes.NewReader(signature), bytes.NewReader(content), opts); err != nil {
			t.Errorf("%s: %v", s.signature, err)
		}
		if _, err := openpgp.VerifyDetached(bytes.NewReader(signature), bytes.NewReader(content[1:]), opts); !errors.Is(err, onecrypto.ErrTampered) {
			t.Errorf("%s over other content: %v", s.signature, err)
		}
	}
}

// Both halves of a composite signature have to hold (RFC 9980 5.2.3): the
// EdDSA one comes first and the ML-DSA one ends the packet.
func TestCompositeNeedsBothSignatures(t *testing.T) {
	content := []byte("both or nothing")
	for _, s := range []struct {
		typ     openpgp.KeyType
		quantum int
	}{{openpgp.MLDSA65Ed25519, 3309}, {openpgp.MLDSA87Ed448, 4627}} {
		c := generated(t, &openpgp.GenerateOptions{Type: s.typ})
		var b bytes.Buffer
		if err := openpgp.SignDetached(&b, bytes.NewReader(content), []openpgp.Signer{{Certificate: c}}, nil); err != nil {
			t.Fatal(err)
		}
		opts := &openpgp.VerifyOptions{Certificates: openpgp.Keyring{c}}
		if _, err := openpgp.VerifyDetached(bytes.NewReader(b.Bytes()), bytes.NewReader(content), opts); err != nil {
			t.Fatal(err)
		}
		for name, i := range map[string]int{"ML-DSA": 40, "EdDSA": s.quantum + 3} {
			_, err := openpgp.VerifyDetached(bytes.NewReader(flip(b.Bytes(), i)), bytes.NewReader(content), opts)
			if !errors.Is(err, onecrypto.ErrTampered) {
				t.Errorf("altered %s signature: %v", name, err)
			}
		}
	}
}

func generated(t testing.TB, o *openpgp.GenerateOptions) *openpgp.Certificate {
	t.Helper()
	o.UserIDs = []string{"Ada <ada@example.org>"}
	c, err := openpgp.Generate(o)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestPostQuantumRoundTrip(t *testing.T) {
	for _, typ := range []openpgp.KeyType{openpgp.MLDSA65Ed25519, openpgp.MLDSA87Ed448, openpgp.SLHDSA128f, openpgp.SLHDSA128s} {
		passphrase := []byte("correct horse")
		c := generated(t, &openpgp.GenerateOptions{Type: typ, Passphrase: passphrase})
		open := func(*openpgp.Key) ([]byte, error) { return passphrase, nil }
		sign := openpgp.SignOptions{Passphrase: open}
		message, err := openpgp.EncryptBytes([]byte("text"), openpgp.Keyring{c},
			&openpgp.EncryptOptions{Signers: []openpgp.Signer{{Certificate: c}}, Sign: sign})
		if err != nil {
			t.Fatal(typ, err)
		}
		plain, _, err := openpgp.DecryptBytes(message, openpgp.Keyring{c},
			&openpgp.DecryptOptions{Passphrase: open, Verify: &openpgp.VerifyOptions{Certificates: openpgp.Keyring{c}}})
		if err != nil || string(plain) != "text" {
			t.Fatal(typ, err)
		}
	}
}

// A version 4 key can carry an ML-KEM-768 subkey (RFC 9980 3.5), which is then
// used in place of the classical one unless the caller says otherwise.
func TestVersion4PostQuantumSubkey(t *testing.T) {
	c := generated(t, &openpgp.GenerateOptions{Type: openpgp.Curve25519Legacy})
	if _, err := c.AddSubkey(openpgp.MLKEM1024X448, openpgp.UsageEncryptStorage, nil); !errors.Is(err, onecrypto.ErrUnsupported) {
		t.Fatalf("ML-KEM-1024 in a version 4 key: %v", err)
	}
	if _, err := c.AddSubkey(openpgp.MLKEM768X25519, openpgp.UsageEncryptStorage|openpgp.UsageEncryptCommunications, nil); err != nil {
		t.Fatal(err)
	}
	for _, s := range []struct {
		classical openpgp.Keyring
		want      packet.PublicKeyAlgorithm
	}{{nil, packet.MLKEM768X25519}, {openpgp.Keyring{c}, packet.ECDH}} {
		message, err := openpgp.EncryptBytes([]byte("text"), openpgp.Keyring{c}, &openpgp.EncryptOptions{ClassicalOnly: s.classical})
		if err != nil {
			t.Fatal(err)
		}
		_, result, err := openpgp.DecryptBytes(message, openpgp.Keyring{c}, nil)
		if err != nil || result.RecipientKey.Public.Algorithm != s.want {
			t.Fatalf("recipient %v, %v", result.RecipientKey.Public.Algorithm, err)
		}
	}
}

// GnuPG's LibrePGP keys: read as it exports them, and written to in the same
// form.
func TestKyber(t *testing.T) {
	for _, kind := range []string{"ky768_cv25519", "ky1024_cv448", "ky768_bp256", "ky1024_bp384"} {
		keys := pqRing(t, kind+".sec.asc")
		plain, _, err := openpgp.DecryptBytes(load("pq/"+kind+".enc.pgp"), keys, nil)
		if err != nil || string(plain) != "encrypted by GnuPG to a Kyber key\n" {
			t.Fatalf("%s: %q, %v", kind, plain, err)
		}
		if _, err := openpgp.EncryptBytes([]byte("text"), keys, nil); !errors.Is(err, onecrypto.ErrPolicy) {
			t.Errorf("%s: LibrePGP written without being asked for: %v", kind, err)
		}
		message, err := openpgp.EncryptBytes([]byte("text"), keys, &openpgp.EncryptOptions{Format: openpgp.FormatLibrePGP})
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		if plain, _, err = openpgp.DecryptBytes(message, keys, nil); err != nil || string(plain) != "text" {
			t.Fatalf("%s: %v", kind, err)
		}
		// A new passphrase covers the Kyber secret too.
		if err := keys[0].ChangePassphrase([]byte("new"), nil); err != nil {
			t.Fatal(err)
		}
		if _, _, err := openpgp.DecryptBytes(message, keys, nil); !errors.Is(err, onecrypto.ErrPassphrase) {
			t.Fatalf("%s after locking: %v", kind, err)
		}
		open := &openpgp.DecryptOptions{Passphrase: func(*openpgp.Key) ([]byte, error) { return []byte("new"), nil }}
		if plain, _, err = openpgp.DecryptBytes(message, keys, open); err != nil || string(plain) != "text" {
			t.Fatalf("%s locked: %v", kind, err)
		}
	}
}

// Whatever part of a composite session key packet is altered, the message
// fails as an altered one does, and the stand-in session key stays the same
// from call to call (RFC 9580 13.5).
func TestCompositeStandIn(t *testing.T) {
	keys := pqRing(t, "a1.sec.asc")
	message, err := openpgp.EncryptBytes([]byte("text"), keys, nil)
	if err != nil {
		t.Fatal(err)
	}
	length := int(message[1])
	header := 2
	if length >= 192 {
		length, header = (length-192)<<8+int(message[2])+192, 3
	}
	end := header + length
	// The ECDH ciphertext, the ML-KEM ciphertext and the wrapped key end the
	// packet.
	for name, at := range map[string]int{"ECDH": end - 40 - 1 - 1088 - 32, "ML-KEM": end - 100, "wrapped": end - 2} {
		bad := bytes.Clone(message)
		bad[at] ^= 1
		if _, _, err := openpgp.DecryptBytes(bad, keys, nil); !errors.Is(err, onecrypto.ErrTampered) || !errors.Is(err, onecrypto.ErrWrongKey) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// RFC 9980 7.2.
func TestPostQuantumSubkeyBoundWithSHA1(t *testing.T) {
	for name, want := range map[string]bool{"binding-sha1.pgp": false, "binding-sha256.pgp": true} {
		_, err := openpgp.EncryptBytes([]byte("text"), pqRing(t, name), nil)
		if (err == nil) != want {
			t.Errorf("%s: %v", name, err)
		}
	}
}
