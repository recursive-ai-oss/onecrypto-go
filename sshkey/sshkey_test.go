package sshkey_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/sshkey"
)

func read(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestKeys(t *testing.T) {
	for _, name := range []string{"ed25519", "rsa", "ecdsa"} {
		pub, err := sshkey.ParseAuthorizedKey(read(t, name+".pub"))
		if err != nil {
			t.Fatal(err)
		}
		if got := pub.MarshalAuthorizedKey(); !bytes.Equal(got, read(t, name+".pub")) {
			t.Errorf("%s: line differs: %s", name, got)
		}
		k, err := sshkey.ParsePrivateKey(read(t, name), nil, policy.Limits{})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !bytes.Equal(k.PublicKey.Blob, pub.Blob) || k.Comment != pub.Comment {
			t.Errorf("%s: wrong key", name)
		}
		for _, o := range []sshkey.MarshalOptions{{Rounds: 2}, {Rounds: 2, Cipher: "aes128-gcm@openssh.com"}} {
			out, err := sshkey.MarshalPrivateKey(k.Key, "c", []byte("pw"), &o)
			if err != nil {
				t.Fatal(err)
			}
			back, err := sshkey.ParsePrivateKey(out, []byte("pw"), policy.Limits{})
			if err != nil || !bytes.Equal(back.PublicKey.Blob, pub.Blob) || back.Comment != "c" {
				t.Fatalf("%s %+v: %v", name, o, err)
			}
		}
		out, err := sshkey.MarshalPrivateKey(k.Key, "c", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sshkey.ParsePrivateKey(out, nil, policy.Limits{}); err != nil {
			t.Fatalf("%s unencrypted: %v", name, err)
		}
	}
	k, err := sshkey.ParseRFC4716(read(t, "rsa.rfc4716"))
	if err != nil {
		t.Fatal(err)
	}
	again, err := sshkey.ParseRFC4716(k.MarshalRFC4716())
	if err != nil || !bytes.Equal(again.Blob, k.Blob) || again.Comment != k.Comment {
		t.Errorf("RFC 4716: %v", err)
	}
}

func TestEncrypted(t *testing.T) {
	want, err := sshkey.ParseAuthorizedKey(read(t, "ed25519.pub"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"enc-aes256-ctr", "enc-aes256-gcm", "enc-aes128-cbc"} {
		data := read(t, name)
		k, err := sshkey.ParsePrivateKey(data, []byte("secret"), policy.Limits{})
		if err != nil || !bytes.Equal(k.PublicKey.Blob, want.Blob) {
			t.Fatalf("%s: %v", name, err)
		}
		for _, bad := range [][]byte{[]byte("wrong"), {}} {
			_, err := sshkey.ParsePrivateKey(data, bad, policy.Limits{})
			if !errors.Is(err, onecrypto.ErrPassphrase) || !errors.Is(err, onecrypto.ErrTampered) {
				t.Errorf("%s: wrong passphrase: %v", name, err)
			}
		}
		if _, err := sshkey.ParsePrivateKey(data, nil, policy.Limits{}); !errors.Is(err, onecrypto.ErrPassphrase) {
			t.Errorf("%s: no passphrase: %v", name, err)
		}
		o := policy.Limits{MaxBcryptRounds: 3}
		if _, err := sshkey.ParsePrivateKey(data, []byte("secret"), o); !errors.Is(err, onecrypto.ErrLimit) {
			t.Errorf("%s: rounds limit: %v", name, err)
		}
	}
}

func TestCertificates(t *testing.T) {
	for _, name := range []string{"ed25519-cert.pub", "ecdsa-cert.pub"} {
		c, err := sshkey.ParseAuthorizedCertificate(read(t, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.VerifySignature(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		// Every altered certificate is refused by the parser or the check.
		for i := range c.Blob {
			b := bytes.Clone(c.Blob)
			b[i] ^= 1
			if d, err := sshkey.ParseCertificate(b); err == nil && d.VerifySignature() == nil {
				t.Fatalf("%s: byte %d altered and accepted", name, i)
			}
			if _, err := sshkey.ParseCertificate(c.Blob[:i]); err == nil {
				t.Fatalf("%s: truncated at %d and accepted", name, i)
			}
		}
	}
	c, _ := sshkey.ParseAuthorizedCertificate(read(t, "ed25519-cert.pub"))
	if c.Serial != 42 || c.KeyID != "identity" || len(c.Principals) != 2 || c.CertType != sshkey.UserCertificate {
		t.Errorf("fields: %+v", c)
	}
	if !c.ValidAt(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) || c.ValidAt(time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Error("validity")
	}
}

// TestAlteredPrivateKey alters each byte of unencrypted private keys: the
// parser must refuse or accept without failing in another way.
func TestAlteredPrivateKey(t *testing.T) {
	for _, name := range []string{"ed25519", "rsa", "ecdsa"} {
		block, _ := pem.Decode(read(t, name))
		for i := range block.Bytes {
			for _, v := range []byte{block.Bytes[i] ^ 1, 0, 1} {
				b := bytes.Clone(block.Bytes)
				b[i] = v
				sshkey.ParsePrivateKey(b, nil, policy.Limits{})
			}
		}
	}
}

func TestMalformed(t *testing.T) {
	pub, _ := sshkey.ParseAuthorizedKey(read(t, "ecdsa.pub"))
	off := bytes.Clone(pub.Blob)
	off[len(off)-1] ^= 1
	for name, blob := range map[string][]byte{
		"off the curve": off, "trailing": append(bytes.Clone(pub.Blob), 0),
		"huge length": {0x80, 0, 0, 0}, "empty": {},
	} {
		if _, err := sshkey.ParsePublicKey(blob); !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, mpint := range [][]byte{{0, 0, 0, 1, 0x80}, {0, 0, 0, 2, 0, 0x7f}, {0, 0, 0, 1, 0}} {
		if _, err := sshkey.NewReader(mpint).Mpint(); !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("mpint %x: %v", mpint, err)
		}
	}
}

func FuzzParsePublicKey(f *testing.F) {
	for _, name := range []string{"ed25519", "rsa", "ecdsa"} {
		k, err := sshkey.ParseAuthorizedKey(read(f, name+".pub"))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(k.Blob)
		f.Add(read(f, name+".pub"))
	}
	f.Add(read(f, "rsa.rfc4716"))
	f.Add(read(f, "ed25519-cert.pub"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if k, err := sshkey.ParsePublicKey(data); err == nil {
			n, err := sshkey.NewPublicKey(k.Key())
			if k.Application() == "" && (err != nil || !bytes.Equal(n.Blob, k.Blob)) {
				t.Fatal("accepted key does not re-encode to itself")
			}
		}
		if k, err := sshkey.ParseAuthorizedKey(data); err == nil {
			if _, err := sshkey.ParseAuthorizedKey(k.MarshalAuthorizedKey()); err != nil {
				t.Fatalf("written line does not parse: %v", err)
			}
		}
		sshkey.ParseRFC4716(data)
		sshkey.ParseAuthorizedCertificate(data)
		if c, err := sshkey.ParseCertificate(data); err == nil {
			c.VerifySignature()
		}
	})
}

func FuzzParsePrivateKey(f *testing.F) {
	for _, name := range []string{"ed25519", "rsa", "ecdsa", "enc-aes256-ctr", "enc-aes256-gcm"} {
		f.Add(read(f, name))
	}
	o := policy.Limits{MaxBcryptRounds: 4}
	f.Fuzz(func(t *testing.T, data []byte) {
		sshkey.Inspect(data)
		sshkey.ParsePrivateKey(data, []byte("secret"), o)
	})
}

func ExampleMarshalPrivateKey() {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fmt.Println(err)
		return
	}
	file, err := sshkey.MarshalPrivateKey(key, "me@example.org", []byte("correct horse"), nil)
	if err != nil {
		fmt.Println(err)
		return
	}
	k, err := sshkey.ParsePrivateKey(file, []byte("correct horse"), policy.Limits{})
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(k.PublicKey.Type, k.Comment, key.Equal(k.Key))
	// Output: ssh-ed25519 me@example.org true
}
