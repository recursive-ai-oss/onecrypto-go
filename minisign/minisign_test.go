package minisign

import (
	"bytes"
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

// Signatures and keys made by the minisign tool.
func TestToolFiles(t *testing.T) {
	key, err := ParsePublicKey(read(t, "minisign.pub"))
	if err != nil {
		t.Fatal(err)
	}
	message := read(t, "minisign-message")
	for _, c := range []struct {
		file   string
		legacy bool
		want   error
	}{
		{"minisign-prehashed.minisig", false, nil},
		{"minisign-unicode-comment.minisig", false, nil},
		{"minisign-legacy-allowed.minisig", true, nil},
		{"minisign-legacy-refused.minisig", false, errs.ErrPolicy},
		{"minisign-trusted-comment-altered.minisig", false, errs.ErrTampered},
		{"minisign-signature-altered.minisig", false, errs.ErrTampered},
		{"minisign-global-signature-altered.minisig", false, errs.ErrTampered},
		{"minisign-key-id-altered.minisig", false, errs.ErrWrongKey},
		{"minisign-truncated-signature.minisig", false, errs.ErrFormat},
		{"minisign-missing-global.minisig", false, errs.ErrFormat},
	} {
		v, err := Verify(read(t, c.file), bytes.NewReader(message), key, &VerifyOptions{AllowLegacy: c.legacy})
		if !errors.Is(err, c.want) || (err != nil) != (v == nil) {
			t.Errorf("%s: %v", c.file, err)
		}
	}
	if _, err := ParsePrivateKey(read(t, "minisign.key"), nil, policy.Limits{}); err != nil {
		t.Error("unprotected key:", err)
	}
	locked := read(t, "minisign-locked.key")
	if _, err := ParsePrivateKey(locked, []byte("pass word"), policy.Limits{}); err != nil {
		t.Error("protected key:", err)
	}
	for _, pass := range [][]byte{nil, []byte("pass worf")} {
		if _, err := ParsePrivateKey(locked, pass, policy.Limits{}); !errors.Is(err, errs.ErrPassphrase) {
			t.Error("passphrase:", err)
		}
	}
	for _, name := range []string{"minisign-opslimit.key", "minisign-memlimit.key"} {
		if _, err := ParsePrivateKey(read(t, name), []byte("pass word"), policy.Limits{}); !errors.Is(err, errs.ErrLimit) {
			t.Error(name, err)
		}
	}
}

func TestParameters(t *testing.T) {
	// What the tool writes and the scrypt parameters it means.
	if logN, r, p := scryptParams(opsLimit, memLimit); logN != 20 || r != 8 || p != 1 {
		t.Fatal(logN, r, p)
	}
}

func TestRoundTrip(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	secret, err := key.Marshal(nil)
	if err != nil {
		t.Fatal(err)
	}
	again, err := ParsePrivateKey(secret, nil, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	public, err := ParsePublicKey(again.Public().Marshal())
	if err != nil {
		t.Fatal(err)
	}
	sig, err := Sign(bytes.NewReader([]byte("m")), again, &SignOptions{TrustedComment: "t"})
	if err != nil {
		t.Fatal(err)
	}
	if v, err := Verify(sig, bytes.NewReader([]byte("m")), public, nil); err != nil || v.TrustedComment != "t" {
		t.Fatal(err)
	}
	if _, err := Verify(sig, bytes.NewReader([]byte("n")), public, nil); !errors.Is(err, errs.ErrTampered) {
		t.Fatal(err)
	}
	if _, err := Sign(bytes.NewReader(nil), key, &SignOptions{TrustedComment: "a\nb"}); !errors.Is(err, errs.ErrFormat) {
		t.Fatal(err)
	}
}

func FuzzParse(f *testing.F) {
	for _, name := range []string{"minisign.pub", "minisign.key", "minisign-prehashed.minisig"} {
		f.Add(read(f, name))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if k, err := ParsePublicKey(data); err == nil {
			if again, err := ParsePublicKey(k.Marshal()); err != nil || again.ID != k.ID || !again.Key.Equal(k.Key) {
				t.Fatal("public key changed", err)
			}
		}
		ParseSignature(data)
		// No passphrase: a fuzzed protected key would only spend time in scrypt.
		ParsePrivateKey(data, nil, policy.Limits{})
	})
}
