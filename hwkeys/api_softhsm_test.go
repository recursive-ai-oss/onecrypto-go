package hwkeys_test

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/hwkeys"
	"recursiveai.org/go/onecrypto/pkix"
)

func wantReason(t *testing.T, what string, err error, reason hwkeys.Reason, is ...error) {
	t.Helper()
	var e *hwkeys.Error
	if !errors.As(err, &e) || e.Reason != reason {
		t.Errorf("%s: got %v, want reason %v", what, err, reason)
	}
	for _, target := range is {
		if !errors.Is(err, target) {
			t.Errorf("%s: %v does not match %v", what, err, target)
		}
	}
}

// ca makes a root with a key in memory, to certify keys of a token.
func ca(t *testing.T, s *hwkeys.Session) (*pkix.Certificate, crypto.Signer) {
	t.Helper()
	key := generate(t, s, hwkeys.KeySpec{Curve: hwkeys.P384, Label: "ca"})
	root, err := pkix.CreateRoot(name(t, "CN=CA"), key, time.Now().Add(-time.Hour), 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	return root, key
}

func TestReasons(t *testing.T) {
	s := softHSM(t, nil)
	path := os.Getenv("HWKEYS_TEST_MODULE")
	if path == "" {
		path = "/usr/lib/softhsm/libsofthsm2.so"
	}
	module, err := hwkeys.LoadModule(path)
	if err != nil {
		t.Fatal(err)
	}
	defer module.Close()
	slot, err := module.FindSlot("")
	if err != nil {
		t.Fatalf("the only token: %v", err)
	}
	if info, err := slot.TokenInfo(); err != nil || info.Label != "test" {
		t.Fatalf("%q, %v", info.Label, err)
	}
	_, err = module.FindSlot("nowhere")
	wantReason(t, "no such token", err, hwkeys.TokenAbsent)

	_, err = s.Key(hwkeys.Query{Label: "nothing"})
	wantReason(t, "no key", err, hwkeys.KeyNotFound, hwkeys.ErrKeyNotFound, onecrypto.ErrWrongKey)
	for range 2 {
		generate(t, s, hwkeys.KeySpec{Curve: hwkeys.P256, Label: "twin"})
	}
	_, err = s.Key(hwkeys.Query{Label: "twin"})
	wantReason(t, "two keys", err, hwkeys.AmbiguousKey, onecrypto.ErrWrongKey)
	if errors.Is(err, hwkeys.ErrKeyNotFound) {
		t.Error("several keys read as none")
	}
	wantReason(t, "second login", s.Login([]byte(pin)), hwkeys.AlreadyLoggedIn)

	public := &brainpool.PublicKey{}
	_, err = s.Keys(hwkeys.Query{PublicKey: public})
	wantReason(t, "Keys", err, hwkeys.Argument, onecrypto.ErrFormat)
	_, err = s.Certificates(hwkeys.Query{PublicKey: public})
	wantReason(t, "Certificates", err, hwkeys.Argument, onecrypto.ErrFormat)
	_, err = s.FindKey(nil)
	wantReason(t, "FindKey(nil)", err, hwkeys.Argument)

	if err := s.Logout(); err != nil {
		t.Fatal(err)
	}
	_, err = s.Key(hwkeys.Query{Label: "twin"})
	wantReason(t, "not logged in", err, hwkeys.NotLoggedIn, onecrypto.ErrPassphrase)
	if errors.Is(err, onecrypto.ErrWrongKey) {
		t.Error("not logged in reads as a wrong key")
	}
	wantReason(t, "wrong PIN", s.Login([]byte("11111111")), hwkeys.BadPIN, onecrypto.ErrPassphrase)

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	_, err = s.Keys(hwkeys.Query{})
	wantReason(t, "closed session", err, hwkeys.Closed, fs.ErrClosed)
	if err := module.Close(); err != nil {
		t.Fatal(err)
	}
	_, err = module.Info()
	wantReason(t, "closed module", err, hwkeys.Closed, fs.ErrClosed)
}

// The empty label is the only token there is, and an error with several.
func TestSeveralTokens(t *testing.T) {
	path, util := os.Getenv("HWKEYS_TEST_MODULE"), os.Getenv("HWKEYS_TEST_UTIL")
	if path == "" || util == "" {
		t.Skip("set HWKEYS_TEST_MODULE and HWKEYS_TEST_UTIL")
	}
	dir := t.TempDir()
	conf := filepath.Join(dir, "softhsm2.conf")
	if err := os.WriteFile(conf, []byte("directories.tokendir = "+dir+"\nobjectstore.backend = file\nlog.level = ERROR\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SOFTHSM2_CONF", conf)
	for _, label := range []string{"one", "two"} {
		if out, err := exec.Command(util, "--module", path, "--init-token", "--free", "--label", label,
			"--so-pin", "84620573", "--pin", pin).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	module, err := hwkeys.LoadModule(path)
	if err != nil {
		t.Fatal(err)
	}
	defer module.Close()
	_, err = module.FindSlot("")
	wantReason(t, "two tokens", err, hwkeys.AmbiguousToken)
	if _, err := module.FindSlot("two"); err != nil {
		t.Error(err)
	}
}

// Logging out in one session ends the keys of every session.
func TestLogoutEndsKeys(t *testing.T) {
	s := softHSM(t, nil)
	root, caKey := ca(t, s)
	rsaKey := generate(t, s, hwkeys.KeySpec{RSABits: 2048, Label: "rsa"}).(*hwkeys.RSAKey)
	ecKey := generate(t, s, hwkeys.KeySpec{Curve: hwkeys.P256, Label: "ec"}).(*hwkeys.ECKey)
	edKey := generate(t, s, hwkeys.KeySpec{Curve: hwkeys.Ed25519, Label: "ed"})
	cert := issue(t, root, caKey, rsaKey, "CN=mail")
	var sealed bytes.Buffer
	if err := cms.Encrypt(&sealed, bytes.NewReader([]byte("content")),
		[]cms.Recipient{{Certificate: cert, PKCS1v15: true}}, nil); err != nil {
		t.Fatal(err)
	}

	other, err := s.Slot().OpenSession(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Logout(); err != nil {
		t.Fatal(err)
	}

	digest := sha256.Sum256(nil)
	peer, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	check := func(when string) {
		t.Helper()
		for what, use := range map[string]func() error{
			"RSA sign": func() error { _, err := rsaKey.Sign(nil, digest[:], crypto.SHA256); return err },
			"EC sign":  func() error { _, err := ecKey.Sign(nil, digest[:], crypto.SHA256); return err },
			"Ed sign":  func() error { _, err := edKey.Sign(nil, digest[:], crypto.Hash(0)); return err },
			"ECDH":     func() error { _, err := ecKey.SharedSecret(peer.PublicKey().Bytes()); return err },
			"decrypt": func() error {
				_, err := rsaKey.Decrypt(nil, make([]byte, 256), &rsa.PKCS1v15DecryptOptions{SessionKeyLen: 32})
				return err
			},
			"cms.Sign": func() error {
				_, err := cms.SignBytes([]byte("content"), []cms.Signer{{Certificate: cert, Key: rsaKey}}, nil)
				return err
			},
			"cms.Decrypt": func() error {
				var plain bytes.Buffer
				_, err := cms.Decrypt(&plain, bytes.NewReader(sealed.Bytes()), []cms.RecipientKey{{Certificate: cert, Key: rsaKey}},
					&cms.DecryptOptions{AllowUnauthenticated: true})
				if plain.Len() != 0 {
					t.Error("plaintext from a dead key")
				}
				return err
			},
		} {
			err := use()
			if !errors.Is(err, fs.ErrClosed) || errors.Is(err, onecrypto.ErrWrongKey) || errors.Is(err, rsa.ErrDecryption) {
				t.Errorf("%s, %s: %v", when, what, err)
			}
			if what != "cms.Sign" && !errors.Is(err, onecrypto.ErrKeyUnavailable) {
				t.Errorf("%s, %s: not marked as never asked: %v", when, what, err)
			}
		}
		if rsaKey.Supports(crypto.SHA256) || ecKey.Supports(crypto.SHA256) || edKey.Supports(crypto.Hash(0)) ||
			rsaKey.SupportsDecryption(nil) {
			t.Errorf("%s: a dead key says it can", when)
		}
	}
	check("logged out")
	if err := s.Login([]byte(pin)); err != nil {
		t.Fatal(err)
	}
	check("logged in again")
	again, err := s.Key(hwkeys.Query{Label: "rsa"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := again.Sign(nil, digest[:], crypto.SHA256); err != nil {
		t.Errorf("a key opened again: %v", err)
	}
}

func TestFindKey(t *testing.T) {
	s := softHSM(t, nil)
	root, caKey := ca(t, s)
	digest := sha256.Sum256([]byte("message"))
	certs := map[string]*x509.Certificate{}
	for what, spec := range map[string]hwkeys.KeySpec{"RSA": {RSABits: 2048}, "P-256": {Curve: hwkeys.P256},
		"Ed25519": {Curve: hwkeys.Ed25519}} {
		spec.Label, spec.ID = what, []byte(what)
		key := generate(t, s, spec)
		cert := issue(t, root, caKey, key, "CN="+what)
		certs[what] = cert
		_, err := s.FindKey(cert)
		wantReason(t, what+" without the certificate on the token", err, hwkeys.KeyNotFound, hwkeys.ErrKeyNotFound)
		if err := s.ImportCertificate(cert.Raw, what, spec.ID); err != nil {
			t.Fatal(err)
		}
		found, err := s.FindKey(cert)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if !found.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(cert.PublicKey) {
			t.Errorf("%s: another public key", what)
		}
		opts := crypto.SignerOpts(crypto.SHA256)
		if what == "Ed25519" {
			opts = crypto.Hash(0)
		}
		if _, err := found.Sign(nil, digest[:], opts); err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}

	// A certificate filed under the ID of a key that is not its own.
	for what, spec := range map[string]hwkeys.KeySpec{"RSA": {RSABits: 2048}, "P-256": {Curve: hwkeys.P256}} {
		id := []byte("wrong " + what)
		spec.ID = id
		generate(t, s, spec)
		stranger := generate(t, s, hwkeys.KeySpec{RSABits: spec.RSABits, Curve: spec.Curve, ID: []byte("stranger " + what)})
		cert := issue(t, root, caKey, stranger, "CN=stranger "+what)
		if err := s.ImportCertificate(cert.Raw, what, id); err != nil {
			t.Fatal(err)
		}
		key, err := s.FindKey(cert)
		if what == "RSA" {
			wantReason(t, "another RSA key", err, hwkeys.KeyNotFound)
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		sig, err := key.Sign(nil, digest[:], crypto.SHA256)
		if sig != nil || !errors.Is(err, onecrypto.ErrTampered) {
			t.Errorf("a signature of another EC key: %v", err)
		}
	}

	if err := s.Logout(); err != nil {
		t.Fatal(err)
	}
	_, err := s.FindKey(certs["RSA"])
	wantReason(t, "not logged in", err, hwkeys.NotLoggedIn, onecrypto.ErrPassphrase)
}

// A certificate that crypto/x509 cannot read is given in the pkix form.
func TestCertificateForms(t *testing.T) {
	s := softHSM(t, nil)
	root, caKey := ca(t, s)
	key, err := brainpool.GenerateKey(brainpool.P256r1(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for label, public := range map[string]crypto.PublicKey{"brainpool": key.Public(), "ecdsa": caKey.Public().(*ecdsa.PublicKey)} {
		info, err := pkix.NewPublicKeyInfo(public)
		if err != nil {
			t.Fatal(err)
		}
		c, err := pkix.CreateCertificate(&pkix.CertificateTemplate{Subject: name(t, "CN="+label), PublicKey: info,
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}, root, caKey, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.ImportCertificate(c.Raw, label, []byte(label)); err != nil {
			t.Fatal(err)
		}
		found, err := s.Certificates(hwkeys.Query{Label: label})
		if err != nil || len(found) != 1 {
			t.Fatalf("%s: %d, %v", label, len(found), err)
		}
		old := label == "brainpool"
		if (found[0].Certificate == nil) != old || (found[0].PKIXCertificate != nil) != old {
			t.Errorf("%s: %v, %v", label, found[0].Certificate != nil, found[0].PKIXCertificate != nil)
		}
	}
}
