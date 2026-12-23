//go:build linux && !android && (amd64 || arm64)

package hwkeys_test

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"unicode"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/hwkeys"
)

var compileLiar = sync.OnceValues(func() ([]byte, error) {
	dir, err := os.MkdirTemp("", "liar")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	out := filepath.Join(dir, "liar.so")
	if msg, err := exec.Command("cc", "-shared", "-fPIC", "-o", out, "testdata/liar.c").CombinedOutput(); err != nil {
		return nil, fmt.Errorf("cc: %w: %s", err, msg)
	}
	return os.ReadFile(out)
})

// liar returns the path of a copy of testdata/liar.c as a library, which the
// process has not loaded before, with the lie set.
func liar(t *testing.T, lie string) string {
	t.Helper()
	if _, err := exec.LookPath("cc"); err != nil {
		t.Skip("no C compiler for the test module")
	}
	library, err := compileLiar()
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "liar.so")
	if err := os.WriteFile(out, library, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LIAR", lie)
	if os.Getenv("LIAR") != lie {
		t.Fatal("environment")
	}
	return out
}

// talk uses everything of a module, and returns the first error.
func talk(path string, use func(*hwkeys.Session) error) error {
	return talkWith(path, nil, use)
}

func talkWith(path string, opts *hwkeys.SessionOptions, use func(*hwkeys.Session) error) error {
	m, err := hwkeys.Load(path)
	if err != nil {
		return err
	}
	defer m.Close()
	if _, err := m.Info(); err != nil {
		return err
	}
	slot, err := m.Token("liar")
	if err != nil {
		return err
	}
	s, err := slot.OpenSession(opts)
	if err != nil {
		return err
	}
	defer s.Close()
	if err := s.Login([]byte("1234")); err != nil {
		return err
	}
	return use(s)
}

func sign(label string, opts crypto.SignerOpts) func(*hwkeys.Session) error {
	return func(s *hwkeys.Session) error {
		key, err := s.Key(hwkeys.Query{Label: label})
		if err != nil {
			return err
		}
		digest := sha256.Sum256(nil)
		sig, err := key.Sign(nil, digest[:], opts)
		if sig != nil {
			return errors.New("a signature was released")
		}
		return err
	}
}

func TestLyingModule(t *testing.T) {
	rsaSign := sign("rsa", crypto.SHA256)
	pss := sign("rsa", &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: rsa.PSSSaltLengthEqualsHash})
	ec := sign("ec", crypto.SHA256)
	agree := func(s *hwkeys.Session) error {
		key, err := s.Key(hwkeys.Query{Label: "ec"})
		if err != nil {
			return err
		}
		peer, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		_, err = key.(*hwkeys.ECKey).SharedSecret(peer.PublicKey().Bytes())
		return err
	}
	for _, c := range []struct {
		lie    string
		use    func(*hwkeys.Session) error
		reason hwkeys.Reason
	}{
		{"initialize-fails", rsaSign, hwkeys.ReasonModule},
		{"version-unknown", rsaSign, hwkeys.ReasonModule},
		{"no-list", rsaSign, hwkeys.ReasonModule},
		{"slot-count-huge", rsaSign, hwkeys.ReasonLimit},
		{"slot-count-grows", rsaSign, hwkeys.ReasonDevice},
		{"slot-list-always-small", rsaSign, hwkeys.ReasonDevice},
		{"mechanism-count-huge", rsaSign, hwkeys.ReasonLimit},
		{"no-session-handle", rsaSign, hwkeys.ReasonDevice},
		{"pin-locked", rsaSign, hwkeys.ReasonPINLocked},
		{"find-count-huge", rsaSign, hwkeys.ReasonDevice},
		{"find-never-ends", rsaSign, hwkeys.ReasonLimit},
		{"no-object-handle", rsaSign, hwkeys.ReasonDevice},
		{"attribute-huge", rsaSign, hwkeys.ReasonLimit},
		{"label-large", func(s *hwkeys.Session) error { _, err := s.Keys(hwkeys.Query{}); return err }, hwkeys.ReasonLimit},
		{"attribute-grows", rsaSign, hwkeys.ReasonDevice},
		{"modulus-hidden", rsaSign, hwkeys.ReasonKey},
		{"function-missing", rsaSign, hwkeys.ReasonDevice},
		{"vendor-code", rsaSign, hwkeys.ReasonDevice},
		{"too-small", rsaSign, hwkeys.ReasonDevice},
		{"output-huge", rsaSign, hwkeys.ReasonDevice},
		{"output-longer", rsaSign, hwkeys.ReasonDevice},
		{"output-short", rsaSign, hwkeys.ReasonBadSignature},
		{"output-empty", rsaSign, hwkeys.ReasonBadSignature},
		{"output-long", rsaSign, hwkeys.ReasonBadSignature},
		{"output-long", ec, hwkeys.ReasonBadSignature},
		{"", rsaSign, hwkeys.ReasonBadSignature},
		{"", pss, hwkeys.ReasonBadSignature},
		{"", ec, hwkeys.ReasonBadSignature},
		{"output-short", ec, hwkeys.ReasonBadSignature},
		{"output-empty", ec, hwkeys.ReasonBadSignature},
		{"output-huge", ec, hwkeys.ReasonDevice},
	} {
		t.Run(c.lie, func(t *testing.T) {
			err := talk(liar(t, c.lie), c.use)
			var e *hwkeys.Error
			if !errors.As(err, &e) || e.Reason != c.reason {
				t.Fatalf("got %v, want %v", err, c.reason)
			}
		})
	}

	// Once a point is with the token, every failure is one.
	if err := talk(liar(t, "secret-short"), agree); !errors.Is(err, rsa.ErrDecryption) || errors.Is(err, onecrypto.ErrKeyUnavailable) {
		t.Errorf("secret-short: %v", err)
	}
	// A stand-in that cannot be made fails before the ciphertext is sent.
	err := talk(liar(t, "raw-vendor-code"), func(s *hwkeys.Session) error {
		key, err := s.Key(hwkeys.Query{Label: "rsa"})
		if err != nil {
			return err
		}
		_, err = key.(*hwkeys.RSAKey).Decrypt(nil, make([]byte, 256), &rsa.PKCS1v15DecryptOptions{SessionKeyLen: 32})
		return err
	})
	if !errors.Is(err, onecrypto.ErrKeyUnavailable) || errors.Is(err, onecrypto.ErrPolicy) {
		t.Errorf("a failing stand-in: %v", err)
	}
	var messages []string
	for _, lie := range []string{"padding-code", "length-code", "removed-code", "decrypt-huge", "decrypt-too-small", "decrypt-vendor-code", "decrypt-long", ""} {
		for _, opts := range []crypto.DecrypterOpts{nil, &rsa.OAEPOptions{Hash: crypto.SHA256}} {
			if opts != nil && lie == "" {
				continue // a module can return any plaintext
			}
			// The module has no raw RSA, so the stand-in needs a secret.
			secret := &hwkeys.SessionOptions{StandInSecret: bytes.Repeat([]byte{7}, 32)}
			err := talkWith(liar(t, lie), secret, func(s *hwkeys.Session) error {
				key, err := s.Key(hwkeys.Query{Label: "rsa"})
				if err != nil {
					return err
				}
				if _, ok := opts.(*rsa.OAEPOptions); ok {
					// The module offers no OAEP, which is known before anything is sent.
					_, err = key.(*hwkeys.RSAKey).Decrypt(nil, make([]byte, 256), opts)
					if !errors.Is(err, onecrypto.ErrKeyUnavailable) || !errors.Is(err, onecrypto.ErrUnsupported) {
						t.Errorf("OAEP without the mechanism: %v", err)
					}
				}
				_, err = key.(*hwkeys.RSAKey).Decrypt(nil, make([]byte, 256), nil)
				if !errors.Is(err, rsa.ErrDecryption) || errors.Is(err, onecrypto.ErrKeyUnavailable) {
					t.Errorf("%q: %v", lie, err)
				}
				if err != nil {
					messages = append(messages, err.Error())
				}
				// With a session key length there is a stand-in and no error.
				got, err := key.(*hwkeys.RSAKey).Decrypt(nil, make([]byte, 256), &rsa.PKCS1v15DecryptOptions{SessionKeyLen: 32})
				if err != nil || len(got) != 32 {
					t.Errorf("%q stand-in: %x, %v", lie, got, err)
				}
				return nil
			})
			if err != nil {
				t.Fatalf("%q: %v", lie, err)
			}
		}
	}
	for _, m := range messages {
		if m != messages[0] {
			t.Fatalf("decryption failures differ: %q and %q", messages[0], m)
		}
	}
}

func TestHostileStrings(t *testing.T) {
	m, err := hwkeys.Load(liar(t, "strings-unterminated"))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	slot, err := m.Token("liar")
	if err != nil {
		t.Fatal(err)
	}
	info, err := slot.Token()
	if err != nil {
		t.Fatal(err)
	}
	if strings.IndexFunc(info.Manufacturer+info.Model, unicode.IsControl) >= 0 || info.MaxPINLength != 1<<20 {
		t.Fatalf("%q %q %d", info.Manufacturer, info.Model, info.MaxPINLength)
	}
}
