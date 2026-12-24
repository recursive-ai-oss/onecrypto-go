package openpgp_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

var born = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)

// use signs and encrypts with the certificate and reads both back.
func use(t *testing.T, c *openpgp.Certificate, password string) {
	t.Helper()
	unlock := func(*openpgp.Key) ([]byte, error) { return []byte(password), nil }
	ring := openpgp.Keyring{c}
	msg, err := openpgp.EncryptBytes([]byte("hi"), ring, &openpgp.EncryptOptions{
		Signers: []openpgp.Signer{{Certificate: c}}, Sign: openpgp.SignOptions{Passphrase: unlock},
	})
	if err != nil {
		t.Fatal(err)
	}
	plain, _, err := openpgp.DecryptBytes(msg, ring, &openpgp.DecryptOptions{Passphrase: unlock, Verify: &openpgp.VerifyOptions{Signers: ring}})
	if err != nil || string(plain) != "hi" {
		t.Fatal(plain, err)
	}
}

func TestGenerate(t *testing.T) {
	for _, o := range []openpgp.GenerateOptions{
		{}, {Version: 6}, {Type: openpgp.Curve25519Legacy}, {Version: 6, Type: openpgp.Curve448},
		{Type: openpgp.RSA3072}, {Type: openpgp.NISTP256}, {Version: 6, Type: openpgp.NISTP384}, {Type: openpgp.NISTP521},
		{Passphrase: []byte("pw")}, {Version: 6, Passphrase: []byte("pw")},
	} {
		o.UserIDs = []string{"A <a@example.org>"}
		c, err := openpgp.Generate(&o)
		if err != nil {
			t.Fatalf("%+v: %v", o, err)
		}
		use(t, c, "pw")
		if o.Passphrase == nil {
			continue
		}
		_, err = openpgp.SignBytes(nil, []openpgp.Signer{{Certificate: c}}, &openpgp.SignOptions{
			Passphrase: func(*openpgp.Key) ([]byte, error) { return []byte("no"), nil },
		})
		if !errors.Is(err, onecrypto.ErrPassphrase) {
			t.Errorf("wrong passphrase: %v", err)
		}
		open := &openpgp.EditOptions{Passphrase: func(*openpgp.Key) ([]byte, error) { return []byte("pw"), nil }}
		if err := c.ChangePassphrase([]byte("new"), open); err != nil {
			t.Fatal(err)
		}
		use(t, c, "new")
	}
}

func TestEditAndRevoke(t *testing.T) {
	c, err := openpgp.Generate(&openpgp.GenerateOptions{UserIDs: []string{"first"}, Time: born})
	if err != nil {
		t.Fatal(err)
	}
	later := &openpgp.EditOptions{Time: born.Add(time.Hour)}
	at := born.Add(2 * time.Hour)
	primary := c.Primary
	if err := c.AddUserID("second", later); err != nil {
		t.Fatal(err)
	}
	if c.Primary != primary || len(c.UserIDs) != 2 {
		t.Fatal("the certificate lost its keys")
	}
	sub, err := c.AddSubkey(openpgp.Curve25519, openpgp.UsageSign, later)
	if err != nil {
		t.Fatal(err)
	}
	if s := sub.State(at, nil); !s.Valid || s.Usage != openpgp.UsageSign {
		t.Fatalf("signing subkey: %+v", s)
	}
	if err := c.SetExpiry(c.Primary, born.Add(48*time.Hour), later); err != nil {
		t.Fatal(err)
	}
	if s := c.Primary.State(at, nil); !s.Expires.Equal(born.Add(48 * time.Hour)) {
		t.Fatalf("expiry: %+v", s)
	}
	old, err := c.WithoutSecrets()
	if err != nil {
		t.Fatal(err)
	}
	revocation, err := c.RevocationSignature(openpgp.RevocationReason{Code: 2}, later)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Primary.State(at, nil).Valid {
		t.Fatal("making a revocation applied it")
	}
	bad := bytes.Clone(revocation)
	bad[len(bad)-1] ^= 1
	if err := old.AddRevocation(bad); !errors.Is(err, onecrypto.ErrTampered) {
		t.Errorf("forged revocation: %v", err)
	}
	if err := old.AddRevocation(revocation); err != nil {
		t.Fatal(err)
	}
	if s := old.Primary.State(at, nil); s.Valid || !s.Revoked {
		t.Fatalf("revoked: %+v", s)
	}
	// Merging the revoked copy revokes this one.
	if err := c.Merge(old); err != nil {
		t.Fatal(err)
	}
	if s := c.Primary.State(at, nil); !s.Revoked || !c.HasSecret() {
		t.Fatalf("merged: %+v", s)
	}
	other, err := openpgp.Generate(&openpgp.GenerateOptions{UserIDs: []string{"other"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Merge(other); !errors.Is(err, onecrypto.ErrWrongKey) {
		t.Errorf("merging another key: %v", err)
	}
	if _, err := openpgp.EncryptBytes(nil, openpgp.Keyring{c}, &openpgp.EncryptOptions{Time: at, Policy: policy.Standard()}); !errors.Is(err, onecrypto.ErrPolicy) {
		t.Errorf("encrypting to a revoked key: %v", err)
	}
}

// The signatures of a secret subkey that is left out do not pass to the user ID
// before it (RFC 9580 10.1.5).
func TestWriteToLeavesUnknownSecretSubkeyOutWithItsSignatures(t *testing.T) {
	key, err := openpgp.Generate(&openpgp.GenerateOptions{UserIDs: []string{"a"}})
	if err != nil {
		t.Fatal(err)
	}
	var public bytes.Buffer
	if _, err := key.WriteTo(&public); err != nil {
		t.Fatal(err)
	}
	packets, err := packet.Parse(public.Bytes(), policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	binding, err := packet.Append(nil, packets[len(packets)-1])
	if err != nil {
		t.Fatal(err)
	}
	// A secret subkey of version 99, which is not defined, and a signature.
	data := append(bytes.Clone(public.Bytes()), 0xc7, 2, 99, 0)
	ring, err := openpgp.ParseCertificates(append(data, binding...), policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if _, err := ring[0].WriteTo(&out); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), public.Bytes()) {
		t.Errorf("wrote %d octets, want %d", out.Len(), public.Len())
	}
}
