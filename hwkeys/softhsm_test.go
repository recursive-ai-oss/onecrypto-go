package hwkeys_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/hwkeys"
	"recursiveai.org/go/onecrypto/pkix"
)

const pin = "73519462"

// softHSM makes a token in a directory of its own and returns a read-write
// session on it, logged in. It needs SoftHSM 2: HWKEYS_TEST_MODULE names the
// module and HWKEYS_TEST_UTIL the softhsm2-util program.
func softHSM(t *testing.T, opts *hwkeys.SessionOptions) *hwkeys.Session {
	t.Helper()
	path, util := os.Getenv("HWKEYS_TEST_MODULE"), os.Getenv("HWKEYS_TEST_UTIL")
	if path == "" {
		path = "/usr/lib/softhsm/libsofthsm2.so"
	}
	if util == "" {
		util = "softhsm2-util"
	}
	if _, err := os.Stat(path); err != nil {
		t.Skip("no SoftHSM module: set HWKEYS_TEST_MODULE")
	}
	if _, err := exec.LookPath(util); err != nil {
		t.Skip("no softhsm2-util: set HWKEYS_TEST_UTIL")
	}
	dir := t.TempDir()
	conf := filepath.Join(dir, "softhsm2.conf")
	if err := os.WriteFile(conf, []byte("directories.tokendir = "+dir+"\nobjectstore.backend = file\nlog.level = ERROR\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The module reads this through the C library's environment.
	t.Setenv("SOFTHSM2_CONF", conf)
	out, err := exec.Command(util, "--module", path, "--init-token", "--free", "--label", "test",
		"--so-pin", "84620573", "--pin", pin).CombinedOutput()
	if err != nil {
		t.Fatalf("softhsm2-util: %v: %s", err, out)
	}
	module, err := hwkeys.LoadModule(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { module.Close() })
	slot, err := module.FindSlot("test")
	if err != nil {
		t.Fatal(err)
	}
	if opts == nil {
		opts = &hwkeys.SessionOptions{}
	}
	opts.ReadWrite = true
	session, err := slot.OpenSession(opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := session.Login([]byte(pin)); err != nil {
		t.Fatal(err)
	}
	return session
}

func generate(t *testing.T, s *hwkeys.Session, spec hwkeys.KeySpec) hwkeys.Key {
	t.Helper()
	key, err := s.GenerateKey(spec)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func name(t *testing.T, s string) pkix.Name {
	t.Helper()
	n, err := pkix.ParseNameString(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// issue makes a certificate for key, signed by the root's key on the token.
func issue(t *testing.T, root *pkix.Certificate, caKey, key crypto.Signer, subject string) *x509.Certificate {
	t.Helper()
	info, err := pkix.NewPublicKeyInfo(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	c, err := pkix.CreateCertificate(&pkix.CertificateTemplate{Subject: name(t, subject), PublicKey: info,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}, root, caKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := c.X509()
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

// The token's keys issue certificates and sign and decrypt CMS through the
// ordinary calls.
func TestCertificatesAndCMS(t *testing.T) {
	s := softHSM(t, nil)
	caKey := generate(t, s, hwkeys.KeySpec{Curve: hwkeys.P384, Label: "ca"})
	root, err := pkix.CreateRoot(name(t, "CN=Token CA"), caKey, time.Now().Add(-time.Hour), 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	anchor, err := root.X509()
	if err != nil {
		t.Fatal(err)
	}
	if err := anchor.CheckSignatureFrom(anchor); err != nil {
		t.Fatal(err)
	}
	if err := s.ImportCertificate(root.Raw, "ca", caKey.Info().ID); err != nil {
		t.Fatal(err)
	}
	if found, err := s.Certificates(hwkeys.Query{Label: "ca"}); err != nil || len(found) != 1 || !bytes.Equal(found[0].Raw, root.Raw) {
		t.Fatalf("Certificates: %d, %v", len(found), err)
	}

	content := []byte("signed and sealed in a token")
	for what, spec := range map[string]hwkeys.KeySpec{"RSA": {RSABits: 2048}, "P-256": {Curve: hwkeys.P256},
		"P-521": {Curve: hwkeys.P521}, "Ed25519": {Curve: hwkeys.Ed25519}} {
		t.Run(what, func(t *testing.T) {
			spec.Label = what
			key := generate(t, s, spec)
			cert := issue(t, root, caKey, key, "CN="+what)
			signed, err := cms.SignBytes(content, []cms.Signer{{Certificate: cert, Key: key}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			got, _, err := cms.VerifyBytes(signed, &cms.VerifyOptions{Roots: []*x509.Certificate{anchor}, AllowUnknownRevocation: true})
			if err != nil || !bytes.Equal(got, content) {
				t.Fatalf("VerifyBytes: %v", err)
			}
			if what == "Ed25519" {
				return
			}
			// SoftHSM does OAEP with SHA-1 only, so RSA is asked for v1.5.
			var sealed bytes.Buffer
			if err := cms.Encrypt(&sealed, bytes.NewReader(content), []cms.Recipient{{Certificate: cert, PKCS1v15: what == "RSA"}}, nil); err != nil {
				t.Fatal(err)
			}
			var plain bytes.Buffer
			if _, err := cms.Decrypt(&plain, &sealed, []cms.RecipientKey{{Certificate: cert, Key: key}}, &cms.DecryptOptions{AllowUnauthenticated: true}); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(plain.Bytes(), content) {
				t.Fatal("wrong plaintext")
			}
		})
	}
}

func TestRSADecryption(t *testing.T) {
	for what, secret := range map[string][]byte{"derived": nil, "configured": bytes.Repeat([]byte{7}, 32)} {
		t.Run(what, func(t *testing.T) {
			s := softHSM(t, &hwkeys.SessionOptions{StandInSecret: secret})
			key := generate(t, s, hwkeys.KeySpec{RSABits: 2048, Label: "rsa"}).(*hwkeys.RSAKey)
			pub := key.Public().(*rsa.PublicKey)
			message := []byte("0123456789abcdef")
			sealed, err := rsa.EncryptPKCS1v15(rand.Reader, pub, message)
			if err != nil {
				t.Fatal(err)
			}
			session := &rsa.PKCS1v15DecryptOptions{SessionKeyLen: 16}
			for _, opts := range []crypto.DecrypterOpts{nil, session} {
				if got, err := key.Decrypt(nil, sealed, opts); err != nil || !bytes.Equal(got, message) {
					t.Fatalf("Decrypt: %x, %v", got, err)
				}
			}
			// A block that is not padded: raw RSA of a small number.
			bad := bytes.Clone(sealed)
			bad[len(bad)-1] ^= 1
			if _, err := key.Decrypt(nil, bad, nil); !errors.Is(err, rsa.ErrDecryption) ||
				!errors.Is(err, onecrypto.ErrWrongKey) || !errors.Is(err, onecrypto.ErrTampered) ||
				errors.Is(err, onecrypto.ErrKeyUnavailable) {
				t.Fatalf("Decrypt of altered data: %v", err)
			}
			first, err := key.Decrypt(nil, bad, session)
			if err != nil || len(first) != 16 || bytes.Equal(first, message) {
				t.Fatalf("stand-in: %x, %v", first, err)
			}
			// The same from a key opened again.
			again, err := s.Key(hwkeys.Query{Label: "rsa"})
			if err != nil {
				t.Fatal(err)
			}
			second, err := again.(*hwkeys.RSAKey).Decrypt(nil, bad, session)
			if err != nil || !bytes.Equal(first, second) {
				t.Fatalf("the stand-in changed: %x then %x, %v", first, second, err)
			}
			// A message of another length is answered like bad padding.
			short, err := rsa.EncryptPKCS1v15(rand.Reader, pub, []byte("short"))
			if err != nil {
				t.Fatal(err)
			}
			if got, err := key.Decrypt(nil, short, session); err != nil || len(got) != 16 {
				t.Fatalf("short message: %x, %v", got, err)
			}
			for _, wrong := range [][]byte{nil, sealed[1:], bytes.Repeat([]byte{0xff}, len(sealed))} {
				if _, err := key.Decrypt(nil, wrong, session); !errors.Is(err, rsa.ErrDecryption) {
					t.Fatalf("ciphertext of %d octets: %v", len(wrong), err)
				}
			}
		})
	}
}

func TestLifetimesAndErrors(t *testing.T) {
	s := softHSM(t, nil)
	key := generate(t, s, hwkeys.KeySpec{Curve: hwkeys.P256, Label: "ec"}).(*hwkeys.ECKey)
	digest := sha256.Sum256([]byte("x"))
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sig, err := key.Sign(nil, digest[:], crypto.SHA256)
			if err != nil || !ecdsa.VerifyASN1(key.Public().(*ecdsa.PublicKey), digest[:], sig) {
				t.Error(err)
			}
		}()
	}
	wg.Wait()

	if _, err := key.SharedSecret(make([]byte, 65)); !errors.Is(err, onecrypto.ErrFormat) {
		t.Errorf("a point off the curve: %v", err)
	}
	if _, err := s.SignRaw(key, 0x1044, nil, digest[:]); !errors.Is(err, onecrypto.ErrUnsupported) {
		t.Errorf("SignRaw with an unchecked mechanism: %v", err)
	}
	var again *hwkeys.Error
	if err := s.Login([]byte("11111111")); !errors.As(err, &again) || again.Reason != hwkeys.AlreadyLoggedIn {
		t.Errorf("a second login: %v", err)
	}
	if err := s.Logout(); err != nil {
		t.Fatal(err)
	}
	if err := s.Login([]byte("11111111")); !errors.Is(err, onecrypto.ErrPassphrase) {
		t.Errorf("wrong PIN: %v", err)
	}
	if err := s.Login([]byte(pin)); err != nil {
		t.Fatal(err)
	}
	opened, err := s.Key(hwkeys.Query{Label: "ec"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Destroy(opened); err != nil {
		t.Fatal(err)
	}
	if _, err := opened.Sign(nil, digest[:], nil); !errors.Is(err, fs.ErrClosed) || errors.Is(err, onecrypto.ErrWrongKey) {
		t.Errorf("destroyed key: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	_, err = key.Sign(io.Reader(nil), digest[:], nil)
	var e *hwkeys.Error
	if !errors.As(err, &e) || e.Reason != hwkeys.Closed || !errors.Is(err, onecrypto.ErrKeyUnavailable) {
		t.Errorf("closed session: %v", err)
	}
	if _, err := key.SharedSecret(append([]byte{4}, make([]byte, 64)...)); err == nil {
		t.Error("SharedSecret after Close")
	}
}
