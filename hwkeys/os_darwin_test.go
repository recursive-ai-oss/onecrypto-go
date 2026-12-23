//go:build darwin && arm64 && !ios

package hwkeys

// These tests use keys made in memory, which belong to no keychain, and name a
// keychain file that does not exist. They change no keychain of the user, and
// nothing they do can show a window. Those that use a key run only when
// ONECRYPTO_TEST_KEYCHAIN=1 asks for them.

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/hwkeys/internal/seckey"
)

// keychainTest skips unless the environment asks for keychain tests, and fails
// the test if the user's keychain search list or default keychain is not after
// it what it was before. It only reads them.
func keychainTest(t *testing.T) {
	t.Helper()
	if os.Getenv("ONECRYPTO_TEST_KEYCHAIN") != "1" {
		t.Skip("set ONECRYPTO_TEST_KEYCHAIN=1 to run tests that use keychain services")
	}
	read := func() string {
		var all []byte
		for _, command := range []string{"list-keychains", "default-keychain"} {
			out, err := exec.Command("/usr/bin/security", command, "-d", "user").CombinedOutput()
			if err != nil {
				t.Fatalf("security %s: %v", command, err)
			}
			all = append(append(all, command+":\n"...), out...)
		}
		return string(all)
	}
	before := read()
	t.Cleanup(func() {
		if after := read(); after != before {
			t.Errorf("the keychain settings changed\nbefore:\n%safter:\n%s", before, after)
		}
	})
}

func memoryKey(t *testing.T, public crypto.PublicKey, external []byte, isRSA bool) OSKey {
	t.Helper()
	ref, err := seckey.NewKey(external, isRSA, true)
	if err != nil {
		t.Fatal(err)
	}
	k, err := newOSKey(public, &secBackend{ref: ref, public: public}, &OSKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { k.Close() })
	return k
}

func TestSecurityRSA(t *testing.T) {
	keychainTest(t)
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	public := &private.PublicKey
	k := memoryKey(t, public, x509.MarshalPKCS1PrivateKey(private), true).(*OSRSAKey)
	for _, hash := range []crypto.Hash{crypto.SHA1, crypto.SHA256, crypto.SHA384, crypto.SHA512} {
		h := hash.New()
		h.Write([]byte("message"))
		digest := h.Sum(nil)
		for _, opts := range []crypto.SignerOpts{hash, &rsa.PSSOptions{Hash: hash}} {
			sig, err := k.Sign(nil, digest, opts)
			if err != nil {
				t.Fatalf("%v: %v", hash, err)
			}
			if pss, ok := opts.(*rsa.PSSOptions); ok {
				err = rsa.VerifyPSS(public, hash, digest, sig, pss)
			} else {
				err = rsa.VerifyPKCS1v15(public, hash, digest, sig)
			}
			if err != nil {
				t.Fatalf("%v: %v", hash, err)
			}
		}
	}
	if k.Supports(&rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: 20}) {
		t.Error("another salt length")
	}

	message := []byte("a content key of thirty-two octs")
	good, err := rsa.EncryptPKCS1v15(rand.Reader, public, message)
	if err != nil {
		t.Fatal(err)
	}
	oaep, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, public, message, nil)
	if err != nil {
		t.Fatal(err)
	}
	bad := bytes.Clone(good)
	bad[len(bad)-1] ^= 1
	session := &rsa.PKCS1v15DecryptOptions{SessionKeyLen: len(message)}
	for _, c := range []struct {
		ciphertext []byte
		opts       crypto.DecrypterOpts
	}{{good, nil}, {good, session}, {oaep, &rsa.OAEPOptions{Hash: crypto.SHA256}}} {
		if got, err := k.Decrypt(nil, c.ciphertext, c.opts); err != nil || !bytes.Equal(got, message) {
			t.Fatalf("%T: %v", c.opts, err)
		}
	}
	if !k.raw {
		t.Error("the padding is not removed here")
	}
	if got, err := k.Decrypt(nil, bad, session); err != nil || len(got) != len(message) || bytes.Equal(got, message) {
		t.Errorf("stand-in: %v", err)
	}
	if _, err := k.Decrypt(nil, bad, &rsa.OAEPOptions{Hash: crypto.SHA256}); err != errDecryption {
		t.Errorf("OAEP: %v", err)
	}
	k.Close()
	if _, err := k.Decrypt(nil, good, nil); !errors.Is(err, onecrypto.ErrKeyUnavailable) {
		t.Errorf("closed: %v", err)
	}
}

func TestSecurityEC(t *testing.T) {
	keychainTest(t)
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		name := curve.Params().Name
		private, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		own, err := private.ECDH()
		if err != nil {
			t.Fatal(err)
		}
		external := append(own.PublicKey().Bytes(), own.Bytes()...)
		k := memoryKey(t, &private.PublicKey, external, false).(*OSECKey)
		digest := sha256.Sum256([]byte("message"))
		sig, err := k.Sign(nil, digest[:], crypto.SHA256)
		if err != nil || !ecdsa.VerifyASN1(&private.PublicKey, digest[:], sig) {
			t.Fatalf("%s: %v", name, err)
		}
		peer, err := own.Curve().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		want, err := peer.ECDH(own.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		got, err := k.SharedSecret(peer.PublicKey().Bytes())
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s: agreement: %v", name, err)
		}
	}
}

func TestKeychainThatIsNotThere(t *testing.T) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{Raw: []byte{0x30, 0}, PublicKey: &private.PublicKey}
	missing := filepath.Join(t.TempDir(), "absent.keychain-db")
	_, err = FindOSKey(cert, &OSKeyOptions{Keychain: missing})
	var e *Error
	if !errors.As(err, &e) || e.Function != "SecKeychainGetStatus" || errors.Is(err, ErrKeyNotFound) {
		t.Errorf("%v", err)
	}
	// A file that is not there never means the user's own keychains.
	if got, err := OSCertificates(&OSKeyOptions{Keychain: missing}); !errors.As(err, &e) || e.Function != "SecKeychainGetStatus" || got != nil {
		t.Errorf("OSCertificates: %d, %v", len(got), err)
	}
	if _, err := OSCertificates(&OSKeyOptions{Keychain: "relative.keychain"}); !errors.Is(err, onecrypto.ErrFormat) {
		t.Errorf("OSCertificates with a relative path: %v", err)
	}
	if _, err := FindOSKey(cert, &OSKeyOptions{Keychain: "relative.keychain"}); err == nil {
		t.Error("a relative path")
	}
	if _, err := FindOSKey(cert, &OSKeyOptions{LocalMachine: true, Keychain: missing}); !errors.Is(err, onecrypto.ErrUnsupported) {
		t.Errorf("LocalMachine: %v", err)
	}
	if _, err := OpenCNGKey("name", nil); !errors.Is(err, onecrypto.ErrUnsupported) {
		t.Errorf("OpenCNGKey: %v", err)
	}
}
