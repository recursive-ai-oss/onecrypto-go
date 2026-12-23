//go:build windows && (amd64 || arm64)

package hwkeys

// These tests make keys of their own under names no one else uses, in the
// current user's software provider, and delete them when each test ends,
// however it ends. One also adds two certificates of its own to the personal
// store and removes them. Those that make a key run only when
// ONECRYPTO_TEST_CNG=1 asks for them.

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"
	"os"
	"syscall"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/hwkeys/internal/ffi"
	"recursiveai.org/go/onecrypto/hwkeys/internal/mem"
)

// makeKey creates a persisted key and deletes it when the test ends. bits is
// for RSA.
func makeKey(t *testing.T, algorithm string, bits int) string {
	t.Helper()
	if os.Getenv("ONECRYPTO_TEST_CNG") != "1" {
		t.Skip("set ONECRYPTO_TEST_CNG=1 to run tests that keep keys in the user's provider for their duration")
	}
	lib, err := ffi.Open("ncrypt.dll")
	if err != nil {
		t.Fatal(err)
	}
	call := func(name string, args ...uintptr) uint32 {
		fn, err := ffi.Sym(lib, name)
		if err != nil {
			t.Fatal(err)
		}
		return uint32(ffi.Call(fn, args...))
	}
	var pins mem.Pins
	t.Cleanup(pins.Free)
	wide := func(s string) uintptr {
		u, err := syscall.UTF16FromString(s)
		if err != nil {
			t.Fatal(err)
		}
		b, at := pins.Alloc(2 * len(u))
		for i, c := range u {
			binary.LittleEndian.PutUint16(b[2*i:], c)
		}
		return at
	}
	random := make([]byte, 8)
	rand.Read(random)
	name := "onecrypto-test-" + hex.EncodeToString(random)
	provider, providerAt := pins.Alloc(8)
	if s := call("NCryptOpenStorageProvider", providerAt, wide(defaultProvider), 0); s != 0 {
		t.Fatalf("provider: 0x%08x", s)
	}
	p := uintptr(binary.LittleEndian.Uint64(provider))
	t.Cleanup(func() { call("NCryptFreeObject", p) })
	key, keyAt := pins.Alloc(8)
	nameAt := wide(name)
	if s := call("NCryptCreatePersistedKey", p, keyAt, wide(algorithm), nameAt, 0, 0); s != 0 {
		t.Fatalf("create: 0x%08x", s)
	}
	h := uintptr(binary.LittleEndian.Uint64(key))
	if bits != 0 {
		length, lengthAt := pins.Alloc(4)
		binary.LittleEndian.PutUint32(length, uint32(bits))
		if s := call("NCryptSetProperty", h, wide("Length"), lengthAt, 4, 0); s != 0 {
			t.Fatalf("length: 0x%08x", s)
		}
	}
	if s := call("NCryptFinalizeKey", h, 0x40); s != 0 {
		call("NCryptFreeObject", h)
		t.Fatalf("finalize: 0x%08x", s)
	}
	call("NCryptFreeObject", h)
	t.Cleanup(func() {
		again, againAt := pins.Alloc(8)
		if s := call("NCryptOpenKey", p, againAt, nameAt, 0, 0x40); s != 0 {
			t.Errorf("%s was not deleted: 0x%08x", name, s)
			return
		}
		// NCryptDeleteKey frees the handle too.
		if s := call("NCryptDeleteKey", uintptr(binary.LittleEndian.Uint64(again)), 0x40); s != 0 {
			t.Errorf("%s was not deleted: 0x%08x", name, s)
		}
	})
	return name
}

func named(t *testing.T, name string) OSKey {
	t.Helper()
	k, err := OpenCNGKey(name, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { k.Close() })
	return k
}

func TestCNGRSA(t *testing.T) {
	k := named(t, makeKey(t, "RSA", 2048)).(*OSRSAKey)
	public := k.Public().(*rsa.PublicKey)
	for _, hash := range []crypto.Hash{crypto.SHA1, crypto.SHA256, crypto.SHA384, crypto.SHA512} {
		h := hash.New()
		h.Write([]byte("message"))
		digest := h.Sum(nil)
		for _, opts := range []crypto.SignerOpts{hash, &rsa.PSSOptions{Hash: hash},
			&rsa.PSSOptions{Hash: hash, SaltLength: rsa.PSSSaltLengthEqualsHash}} {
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

func TestCNGSigning(t *testing.T) {
	for _, algorithm := range []string{"ECDSA_P256", "ECDSA_P384", "ECDSA_P521"} {
		k := named(t, makeKey(t, algorithm, 0)).(*OSECKey)
		public := k.Public().(*ecdsa.PublicKey)
		digest := sha256.Sum256([]byte("message"))
		sig, err := k.Sign(nil, digest[:], crypto.SHA256)
		if err != nil || !ecdsa.VerifyASN1(public, digest[:], sig) {
			t.Fatalf("%s: %v", algorithm, err)
		}
		point, err := public.ECDH()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := k.SharedSecret(point.Bytes()); !errors.Is(err, onecrypto.ErrKeyUnavailable) {
			t.Errorf("%s: agreement with a signing key: %v", algorithm, err)
		}
	}
}

func TestCNGAgreement(t *testing.T) {
	for _, algorithm := range []string{"ECDH_P256", "ECDH_P384", "ECDH_P521"} {
		k := named(t, makeKey(t, algorithm, 0)).(*OSECKey)
		public, err := k.Public().(*ecdsa.PublicKey).ECDH()
		if err != nil {
			t.Fatal(err)
		}
		peer, err := public.Curve().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		want, err := peer.ECDH(public)
		if err != nil {
			t.Fatal(err)
		}
		got, err := k.SharedSecret(peer.PublicKey().Bytes())
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s: %v", algorithm, err)
		}
		digest := sha256.Sum256(nil)
		if _, err := k.Sign(nil, digest[:], crypto.SHA256); !errors.Is(err, onecrypto.ErrUnsupported) {
			t.Errorf("%s: signing with an agreement key: %v", algorithm, err)
		}
	}
}

func TestCNGNotThere(t *testing.T) {
	if _, err := OpenCNGKey("onecrypto-test-absent", nil); !errors.Is(err, ErrKeyNotFound) {
		t.Errorf("by name: %v", err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "onecrypto-test-absent"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := FindOSKey(cert, nil); !errors.Is(err, ErrKeyNotFound) || !errors.Is(err, onecrypto.ErrWrongKey) {
		t.Errorf("by certificate: %v", err)
	}
	if _, err := FindOSKey(cert, &OSKeyOptions{Keychain: `C:\x`}); !errors.Is(err, onecrypto.ErrUnsupported) {
		t.Errorf("keychain: %v", err)
	}
}

// addCertificate puts der into the current user's personal store and takes it
// out again when the test ends. key, when set, is the name of the CNG key the
// store is told the certificate has.
func addCertificate(t *testing.T, der []byte, key string) {
	t.Helper()
	lib, err := ffi.Open("crypt32.dll")
	if err != nil {
		t.Fatal(err)
	}
	sym := func(name string) uintptr {
		fn, err := ffi.Sym(lib, name)
		if err != nil {
			t.Fatal(err)
		}
		return fn
	}
	open, add, set := sym("CertOpenStore"), sym("CertAddEncodedCertificateToStore"), sym("CertSetCertificateContextProperty")
	remove, closeStore := sym("CertDeleteCertificateFromStore"), sym("CertCloseStore")
	var pins mem.Pins
	t.Cleanup(pins.Free)
	wide := func(s string) uintptr {
		u, err := syscall.UTF16FromString(s)
		if err != nil {
			t.Fatal(err)
		}
		b, at := pins.Alloc(2 * len(u))
		for i, c := range u {
			binary.LittleEndian.PutUint16(b[2*i:], c)
		}
		return at
	}
	// CERT_STORE_PROV_SYSTEM_W, CERT_SYSTEM_STORE_CURRENT_USER.
	store := ffi.Call(open, 10, 0, 0, 0x10000, wide("MY"))
	if store == 0 {
		t.Fatal("the personal store does not open")
	}
	t.Cleanup(func() { ffi.Call(closeStore, store, 0) })
	encoded, encodedAt := pins.Alloc(len(der))
	copy(encoded, der)
	context, contextAt := pins.Alloc(8)
	// X509_ASN_ENCODING, CERT_STORE_ADD_NEW.
	if uint32(ffi.Call(add, store, 1, encodedAt, uintptr(len(der)), 1, contextAt)) == 0 {
		t.Fatal("the certificate was not added")
	}
	cert := uintptr(binary.LittleEndian.Uint64(context))
	t.Cleanup(func() {
		// The call frees the context whether it succeeds or not.
		if uint32(ffi.Call(remove, cert)) == 0 {
			t.Error("a test certificate was not removed from the personal store")
		}
	})
	if key == "" {
		return
	}
	// CRYPT_KEY_PROV_INFO: the container and provider names, then the
	// provider type, flags, parameters and key spec, all zero for CNG.
	info, infoAt := pins.Alloc(48)
	binary.LittleEndian.PutUint64(info, uint64(wide(key)))
	binary.LittleEndian.PutUint64(info[8:], uint64(wide(defaultProvider)))
	// CERT_KEY_PROV_INFO_PROP_ID.
	if uint32(ffi.Call(set, cert, 2, 0, infoAt)) == 0 {
		t.Fatal("the key was not recorded")
	}
}

// Only certificates with a key are listed, and a listed one finds its key.
func TestCNGCertificates(t *testing.T) {
	name := makeKey(t, "ECDSA_P256", 0) // skips unless asked for
	public := named(t, name).Public()
	ca, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(subject string, public crypto.PublicKey) []byte {
		template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: subject},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, template, template, public, ca)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	with, without := issue(name, public), issue(name+"-no-key", &ca.PublicKey)
	addCertificate(t, with, name)
	addCertificate(t, without, "")

	found, err := OSCertificates(nil)
	if err != nil {
		t.Fatal(err)
	}
	var listed *x509.Certificate
	for _, c := range found {
		if bytes.Equal(c.Raw, with) {
			listed = c
		}
		if bytes.Equal(c.Raw, without) {
			t.Error("a certificate without a key is listed")
		}
	}
	if listed == nil {
		t.Fatalf("the certificate is not among the %d listed", len(found))
	}
	key, err := FindOSKey(listed, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()
	digest := sha256.Sum256(nil)
	if sig, err := key.Sign(nil, digest[:], crypto.SHA256); err != nil || !ecdsa.VerifyASN1(public.(*ecdsa.PublicKey), digest[:], sig) {
		t.Errorf("%v", err)
	}
	if _, err := OSCertificates(&OSKeyOptions{Store: "onecrypto-test-no-such-store"}); err == nil {
		t.Error("a store that is not there")
	}
}
