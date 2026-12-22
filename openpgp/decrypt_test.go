package openpgp

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

func unarmored(t testing.TB, name string) []byte {
	t.Helper()
	r, err := packet.NewArmorReader(bytes.NewReader(read(t, name)), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func passwords(p string) *DecryptOptions { return &DecryptOptions{Passwords: [][]byte{[]byte(p)}} }

// The messages of RFC 9580, appendices A.8 to A.12.
func TestDecryptRFC9580(t *testing.T) {
	keys := ring(t, "a4-v6-secret.asc")
	locked := ring(t, "a5-v6-locked.asc")
	unlock := func(*Key) ([]byte, error) { return []byte("correct horse battery staple"), nil }
	plain, _, err := DecryptBytes(read(t, "a8-x25519.asc"), keys, nil)
	if err != nil || string(plain) != "Hello, world!" {
		t.Fatalf("A.8: %q %v", plain, err)
	}
	if plain, _, err = DecryptBytes(read(t, "a8-x25519.asc"), locked, &DecryptOptions{Passphrase: unlock}); err != nil || string(plain) != "Hello, world!" {
		t.Fatalf("A.8 with the locked key: %q %v", plain, err)
	}
	if _, _, err = DecryptBytes(read(t, "a8-x25519.asc"), locked, nil); !errors.Is(err, onecrypto.ErrPassphrase) {
		t.Errorf("locked key: %v", err)
	}
	for name, want := range map[string]string{
		"a9-eax.asc": "Hello, world!", "a10-ocb.asc": "Hello, world!", "a11-gcm.asc": "Hello, world!",
		"a12-argon2-aes128.asc": "Hello, world!", "a12-argon2-aes192.asc": "Hello, world!", "a12-argon2-aes256.asc": "Hello, world!",
	} {
		plain, r, err := DecryptBytes(read(t, name), nil, passwords("password"))
		if err != nil || string(plain) != want {
			t.Errorf("%s: %q %v", name, plain, err)
			continue
		}
		if r.Protection != ProtectionAEAD && r.Protection != ProtectionMDC {
			t.Errorf("%s: protection %v", name, r.Protection)
		}
	}
}

// Every altered octet and every truncation must fail, and release nothing from
// the one-call form.
func TestDecryptAltered(t *testing.T) {
	for _, name := range []string{"a9-eax.asc", "a10-ocb.asc", "a11-gcm.asc", "a8-x25519.asc"} {
		msg := unarmored(t, name)
		var opts *DecryptOptions
		var keys Keyring
		if name == "a8-x25519.asc" {
			keys = ring(t, "a4-v6-secret.asc")
		} else {
			// The session key spares the slow passphrase hashing of the
			// sample in every round.
			k, err := DecryptSessionKey(bytes.NewReader(msg), nil, passwords("password"))
			if err != nil {
				t.Fatal(err)
			}
			opts = &DecryptOptions{SessionKey: k}
		}
		for i := range msg {
			bad := bytes.Clone(msg)
			bad[i] ^= 1
			// Octets that only route the message to a recipient, or say
			// which version the key has, are not authenticated.
			if plain, _, err := DecryptBytes(bad, keys, opts); err == nil && string(plain) != "Hello, world!" {
				t.Errorf("%s: octet %d altered gave %q", name, i, plain)
			} else if err != nil && plain != nil {
				t.Errorf("%s: octet %d: content with an error", name, i)
			}
			if plain, _, err := DecryptBytes(msg[:i], keys, opts); err == nil || plain != nil {
				t.Errorf("%s: truncated to %d: %q %v", name, i, plain, err)
			}
		}
		last := bytes.Clone(msg)
		last[len(last)-1] ^= 1
		_, _, err := DecryptBytes(last, keys, opts)
		if !errors.Is(err, onecrypto.ErrTampered) || !errors.Is(err, onecrypto.ErrWrongKey) {
			t.Errorf("%s: altered tag: %v", name, err)
		}
	}
}

func TestDecryptRefusals(t *testing.T) {
	msg := unarmored(t, "a10-ocb.asc")
	_, _, wrong := DecryptBytes(msg, nil, passwords("Password"))
	if !errors.Is(wrong, onecrypto.ErrWrongKey) {
		t.Errorf("wrong password: %v", wrong)
	}
	if _, _, err := DecryptBytes(msg, nil, nil); !errors.Is(err, onecrypto.ErrWrongKey) {
		t.Errorf("nothing given: %v", err)
	}
	if _, _, err := DecryptBytes(unarmored(t, "a8-x25519.asc"), ring(t, "sq-v6-ed25519.pub.asc"), nil); !errors.Is(err, onecrypto.ErrWrongKey) {
		t.Errorf("public key only: %v", err)
	}
	limited := passwords("password")
	limited.Argon2.MaxMemory = 8
	if _, _, err := DecryptBytes(unarmored(t, "a12-argon2-aes128.asc"), nil, limited); !errors.Is(err, onecrypto.ErrLimit) {
		t.Errorf("Argon2 limit: %v", err)
	}
	if _, _, err := DecryptBytes(unarmored(t, "a7-inline.asc"), nil, nil); !errors.Is(err, onecrypto.ErrPolicy) {
		t.Errorf("not encrypted: %v", err)
	}
	// A symmetrically encrypted data packet without integrity protection.
	sed := append([]byte{0xc9, 40}, make([]byte, 40)...)
	if _, _, err := DecryptBytes(sed, nil, passwords("x")); !errors.Is(err, onecrypto.ErrPolicy) {
		t.Errorf("unprotected data: %v", err)
	}
}

func FuzzDecrypt(f *testing.F) {
	for _, name := range []string{"a8-x25519.asc", "a9-eax.asc", "a10-ocb.asc", "a11-gcm.asc", "a12-argon2-aes128.asc", "a7-inline.asc"} {
		f.Add(unarmored(f, name))
	}
	keys := ring(f, "a4-v6-secret.asc")
	p := policy.Standard()
	p.Limits.MaxDecompressedSize, p.Limits.MaxRecipients = 1<<20, 4
	f.Fuzz(func(t *testing.T, data []byte) {
		opts := passwords("password")
		opts.Policy, opts.AllowUnauthenticated, opts.AllowUnencrypted = p, true, true
		opts.Argon2.MaxMemory, opts.Argon2.MaxPasses = 1<<10, 1
		opts.Verify = &VerifyOptions{Certificates: keys}
		if plain, r, err := DecryptBytes(data, keys, opts); err != nil && plain != nil {
			t.Fatal("content with an error")
		} else if err == nil && r == nil {
			t.Fatal("no result")
		}
	})
}
