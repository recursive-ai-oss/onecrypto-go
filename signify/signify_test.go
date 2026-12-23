package signify

import (
	"errors"
	"os"
	"testing"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/policy"
)

func read(t testing.TB, name string) []byte {
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// Keys and signatures made by the signify tool.
func TestToolFiles(t *testing.T) {
	key, err := ParsePublicKey(read(t, "signify.pub"))
	if err != nil {
		t.Fatal(err)
	}
	message, sig := read(t, "signify-message"), read(t, "signify.sig")
	if err := Verify(message, sig, key); !errors.Is(err, errs.ErrFormat) {
		t.Error("arguments swapped:", err)
	}
	if err := Verify(sig, message, key); err != nil {
		t.Fatal(err)
	}
	if err := Verify(sig, append(message, 0), key); !errors.Is(err, errs.ErrTampered) {
		t.Fatal(err)
	}
	embedded := read(t, "signify-embedded.sig")
	if m, err := VerifyEmbedded(embedded, key); err != nil || string(m) != string(message) {
		t.Fatal(err)
	}
	for n := range embedded {
		if m, err := VerifyEmbedded(embedded[:n], key); err == nil || m != nil {
			t.Fatal("cut accepted at", n)
		}
	}
	if _, err := ParsePrivateKey(read(t, "signify.sec"), nil, policy.Limits{}); err != nil {
		t.Fatal(err)
	}
	locked := read(t, "signify-locked.sec")
	if _, err := ParsePrivateKey(locked, []byte("pass word"), policy.Limits{}); err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePrivateKey(locked, []byte("pass worf"), policy.Limits{}); !errors.Is(err, errs.ErrPassphrase) {
		t.Fatal(err)
	}
	if _, err := ParsePrivateKey(read(t, "signify-rounds.sec"), []byte("pass word"), policy.Limits{}); !errors.Is(err, errs.ErrLimit) {
		t.Fatal(err)
	}
}

func TestRoundTrip(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, pass := range [][]byte{nil, []byte("pw")} {
		secret, err := key.Marshal(pass, 4)
		if err != nil {
			t.Fatal(err)
		}
		again, err := ParsePrivateKey(secret, pass, policy.Limits{})
		if err != nil || again.Number != key.Number {
			t.Fatal(err)
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, name := range []string{"signify.pub", "signify.sec", "signify.sig", "signify-embedded.sig"} {
		f.Add(read(f, name))
	}
	key, err := ParsePublicKey(read(f, "signify.pub"))
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if k, err := ParsePublicKey(data); err == nil {
			if again, err := ParsePublicKey(k.Marshal()); err != nil || again.Number != k.Number {
				t.Fatal("public key changed", err)
			}
		}
		ParseSignature(data)
		VerifyEmbedded(data, key)
		// No passphrase: a fuzzed protected key would only spend time in bcrypt.
		ParsePrivateKey(data, nil, policy.Limits{})
	})
}
