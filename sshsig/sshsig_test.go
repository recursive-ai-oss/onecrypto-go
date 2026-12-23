package sshsig

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/sshkey"
)

func read(t testing.TB, name string) []byte {
	data, err := os.ReadFile("testdata/sshsig-" + name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

var at = &VerifyOptions{Time: time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)}

func verify(t *testing.T, signature, signers, identity string, opts *VerifyOptions) error {
	a, err := ParseAllowedSigners(read(t, signers+".signers"))
	if err != nil {
		return err
	}
	_, err = Verify(read(t, signature), bytes.NewReader(read(t, "message")), "file", identity, a, opts)
	return err
}

// Signatures made by ssh-keygen, one for each key type.
func TestToolSignatures(t *testing.T) {
	for _, name := range []string{"ed25519", "ecdsa-p256", "ecdsa-p384", "ecdsa-p521", "rsa"} {
		if err := verify(t, name+".sig", name, "alice@example.com", at); err != nil {
			t.Error(name, err)
		}
		s, err := Parse(read(t, name+".sig"))
		if err != nil {
			t.Fatal(name, err)
		}
		if err := s.VerifySignatureOnly(bytes.NewReader([]byte("other")), "file", nil); !errors.Is(err, errs.ErrTampered) {
			t.Error(name, "other message:", err)
		}
		if err := s.VerifySignatureOnly(bytes.NewReader(read(t, "message")), "git", nil); !errors.Is(err, errs.ErrPolicy) {
			t.Error(name, "other namespace:", err)
		}
		s.value[len(s.value)-1] ^= 1
		if err := s.VerifySignatureOnly(bytes.NewReader(read(t, "message")), "file", nil); !errors.Is(err, errs.ErrTampered) {
			t.Error(name, "altered:", err)
		}
	}
}

func TestSigners(t *testing.T) {
	times := map[string]time.Time{
		"cert-authority-expired": time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC),
		"before-window":          time.Date(2025, 12, 31, 23, 59, 59, 0, time.UTC),
		"after-window":           time.Date(2027, 1, 1, 0, 0, 1, 0, time.UTC),
	}
	for _, c := range []struct {
		sig, signers, identity string
		ok                     bool
	}{
		{"cert.sig", "cert-authority", "alice@example.com", true},
		{"cert.sig", "cert-authority-principal", "bob@example.com", false},
		{"cert.sig", "cert-authority-expired", "alice@example.com", false},
		{"cert.sig", "cert-without-authority", "alice@example.com", false},
		{"ed25519.sig", "authority-key-signs-nothing", "alice@example.com", false},
		{"ed25519.sig", "negated", "alice@example.com", false},
		{"ed25519.sig", "negation-only", "alice@example.com", false},
		{"ed25519.sig", "wildcard", "alice@example.com", true},
		{"ed25519.sig", "before-window", "alice@example.com", false},
		{"ed25519.sig", "after-window", "alice@example.com", false},
		{"ed25519.sig", "inside-window", "alice@example.com", true},
		{"ed25519.sig", "namespaces", "alice@example.com", true},
		{"ed25519.sig", "namespaces-other", "alice@example.com", false},
		{"ed25519.sig", "signers-unknown-option", "alice@example.com", false},
		{"ed25519.sig", "signers-unterminated-quote", "alice@example.com", false},
		{"sha1.sig", "rsa-sha1-refused", "alice@example.com", false},
	} {
		opts := at
		if when, ok := times[c.signers]; ok {
			opts = &VerifyOptions{Time: when}
		}
		if err := verify(t, c.sig, c.signers, c.identity, opts); (err == nil) != c.ok {
			t.Error(c.sig, c.signers, c.identity, err)
		}
	}
}

func TestSign(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []crypto.Hash{0, crypto.SHA256} {
		sig, err := Sign(bytes.NewReader([]byte("m")), key, "git", &SignOptions{Hash: h})
		if err != nil {
			t.Fatal(err)
		}
		s, err := Parse(sig)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.VerifySignatureOnly(bytes.NewReader([]byte("m")), "git", nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Sign(bytes.NewReader(nil), key, "", nil); err == nil {
		t.Fatal("empty namespace accepted")
	}
}

func TestGlob(t *testing.T) {
	for _, c := range []struct {
		pattern, s string
		want       bool
	}{
		{"*", "", true}, {"a*b*c", "aXbYbZc", true}, {"a*b", "ab", true}, {"a?c", "abc", true},
		{"a?c", "ac", false}, {"*@x", "a@y", false}, {"A", "a", false},
	} {
		if glob(c.pattern, c.s) != c.want {
			t.Error(c)
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, name := range []string{"ed25519.sig", "ed25519.blob", "rsa.sig", "cert.sig"} {
		f.Add(read(f, name))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		s, err := Parse(data)
		if err != nil {
			return
		}
		s.VerifySignatureOnly(bytes.NewReader(nil), s.Namespace, nil)
		if _, err := sshkey.ParsePublicKey(s.PublicKey.Blob); err != nil {
			t.Fatal(err)
		}
	})
}

func FuzzAllowedSigners(f *testing.F) {
	for _, name := range []string{"parse.signers", "cert-authority.signers", "signers-unterminated-quote.signers"} {
		f.Add(read(f, name), "alice@example.com")
	}
	sig := read(f, "ed25519.sig")
	f.Fuzz(func(t *testing.T, data []byte, identity string) {
		a, err := ParseAllowedSigners(data)
		if err != nil {
			return
		}
		Verify(sig, bytes.NewReader(nil), "file", identity, a, at)
	})
}
