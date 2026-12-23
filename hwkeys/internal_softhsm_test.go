//go:build linux && !android && (amd64 || arm64)

// Tests against SoftHSM that need to make objects and keys which the package
// itself does not make.

package hwkeys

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
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/hwkeys/internal/pkcs11"
	"recursiveai.org/go/onecrypto/pkix"
)

// softToken is a session, logged in, with a token of its own. config is added to
// the configuration of SoftHSM.
func softToken(t *testing.T, config string, opts *SessionOptions) *Session {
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
	if err := os.WriteFile(conf, []byte("directories.tokendir = "+dir+
		"\nobjectstore.backend = file\nlog.level = ERROR\n"+config), 0o600); err != nil {
		t.Fatal(err)
	}
	// The module reads this through the C library's environment.
	t.Setenv("SOFTHSM2_CONF", conf)
	if out, err := exec.Command(util, "--module", path, "--init-token", "--free", "--label", "inside",
		"--so-pin", "84620573", "--pin", "73519462").CombinedOutput(); err != nil {
		t.Fatalf("softhsm2-util: %v: %s", err, out)
	}
	module, err := LoadModule(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { module.Close() })
	slot, err := module.FindSlot("inside")
	if err != nil {
		t.Fatal(err)
	}
	if opts == nil {
		opts = &SessionOptions{}
	}
	opts.ReadWrite = true
	s, err := slot.OpenSession(opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Login([]byte("73519462")); err != nil {
		t.Fatal(err)
	}
	return s
}

func createObject(t *testing.T, s *Session, attrs func(*pkcs11.Lib) []pkcs11.Attribute) {
	t.Helper()
	if err := s.use(func(l *pkcs11.Lib) error {
		_, err := l.CreateObject(s.handle, attrs(l))
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// publicRSA adds a public key object, as anyone who can write to a token can.
func publicRSA(t *testing.T, s *Session, id string, pub *rsa.PublicKey) {
	t.Helper()
	createObject(t, s, func(l *pkcs11.Lib) []pkcs11.Attribute {
		return []pkcs11.Attribute{l.Ulong(pkcs11.CKAClass, pkcs11.CKOPublicKey),
			l.Ulong(pkcs11.CKAKeyType, pkcs11.CKKRSA), pkcs11.Bool(pkcs11.CKAToken, true),
			pkcs11.Bool(pkcs11.CKAPrivate, false), {Type: pkcs11.CKALabel, Value: []byte(id)},
			{Type: pkcs11.CKAID, Value: []byte(id)}, {Type: pkcs11.CKAModulus, Value: pub.N.Bytes()},
			{Type: pkcs11.CKAPublicExponent, Value: []byte{1, 0, 1}}}
	})
}

func softKeyRSA(t *testing.T, s *Session, id string) *RSAKey {
	t.Helper()
	k, err := s.Key(Query{ID: []byte(id)})
	if err != nil {
		t.Fatal(err)
	}
	return k.(*RSAKey)
}

// decryptOnlyKey makes an RSA key that may not sign.
func decryptOnlyKey(t *testing.T, s *Session, id string) {
	t.Helper()
	if err := s.use(func(l *pkcs11.Lib) error {
		common := []pkcs11.Attribute{pkcs11.Bool(pkcs11.CKAToken, true),
			{Type: pkcs11.CKALabel, Value: []byte(id)}, {Type: pkcs11.CKAID, Value: []byte(id)}}
		public := append([]pkcs11.Attribute{l.Ulong(pkcs11.CKAModulusBits, 2048),
			{Type: pkcs11.CKAPublicExponent, Value: []byte{1, 0, 1}}}, common...)
		private := append([]pkcs11.Attribute{pkcs11.Bool(pkcs11.CKAPrivate, true),
			pkcs11.Bool(pkcs11.CKASign, false), pkcs11.Bool(pkcs11.CKADecrypt, true)}, common...)
		_, _, err := l.GenerateKeyPair(s.handle, pkcs11.Mechanism{Type: pkcs11.CKMRSAPKCSKeyPairGen}, public, private)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// Keys of a token without raw RSA, reached as a mail program reaches them: a
// decryption key that does not sign, as on a smartcard, and one that does.
func TestDecryptOnlyKey(t *testing.T) {
	const noRaw = "slots.mechanisms = CKM_RSA_PKCS,CKM_RSA_PKCS_KEY_PAIR_GEN\n"
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	commonName := func(s string) pkix.Name {
		n, err := pkix.ParseNameString("CN=" + s)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	root, err := pkix.CreateRoot(commonName("CA"), caKey, time.Now().Add(-time.Hour), 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	for what, c := range map[string]struct {
		signs  bool
		secret []byte
	}{
		"no secret":          {false, nil},
		"secret":             {false, bytes.Repeat([]byte{7}, 32)},
		"signs, no secret":   {true, nil},
		"signs, with secret": {true, bytes.Repeat([]byte{7}, 32)},
	} {
		t.Run(what, func(t *testing.T) {
			secret := c.secret
			s := softToken(t, noRaw, &SessionOptions{StandInSecret: secret})
			if !c.signs {
				decryptOnlyKey(t, s, "mail")
			} else if _, err := s.GenerateKey(KeySpec{RSABits: 2048, ID: []byte("mail"), Label: "mail"}); err != nil {
				t.Fatal(err)
			}
			key := softKeyRSA(t, s, "mail")
			info, err := pkix.NewPublicKeyInfo(key.Public())
			if err != nil {
				t.Fatal(err)
			}
			c, err := pkix.CreateCertificate(&pkix.CertificateTemplate{Subject: commonName("mail"), PublicKey: info,
				NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}, root, caKey, nil)
			if err != nil {
				t.Fatal(err)
			}
			cert, err := c.X509()
			if err != nil {
				t.Fatal(err)
			}
			sessionKey := &rsa.PKCS1v15DecryptOptions{SessionKeyLen: 32}
			if got := key.SupportsDecryption(sessionKey); got != (secret != nil) {
				t.Errorf("SupportsDecryption of a session key: %v", got)
			}
			if !key.SupportsDecryption(&rsa.PKCS1v15DecryptOptions{}) {
				t.Error("SupportsDecryption without a session key length")
			}
			content := []byte("a message")
			var sealed, plain bytes.Buffer
			if err := cms.Encrypt(&sealed, bytes.NewReader(content),
				[]cms.Recipient{{Certificate: cert, PKCS1v15: true}}, nil); err != nil {
				t.Fatal(err)
			}
			_, err = cms.Decrypt(&plain, &sealed, []cms.RecipientKey{{Certificate: cert, Key: key}},
				&cms.DecryptOptions{AllowUnauthenticated: true})
			if secret != nil {
				if err != nil || !bytes.Equal(plain.Bytes(), content) {
					t.Fatalf("with a secret: %q, %v", plain.Bytes(), err)
				}
				return
			}
			if !errors.Is(err, ErrStandInSecretRequired) || !errors.Is(err, onecrypto.ErrPolicy) ||
				!errors.Is(err, onecrypto.ErrKeyUnavailable) || !strings.Contains(err.Error(), "SessionOptions.StandInSecret") || plain.Len() != 0 {
				t.Fatalf("without a secret: %q, %v", plain.Bytes(), err)
			}
			// Without a session key length there is no stand-in to make.
			ciphertext, err := rsa.EncryptPKCS1v15(rand.Reader, key.public, content)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := key.Decrypt(nil, ciphertext, nil); err != nil || !bytes.Equal(got, content) {
				t.Fatalf("Decrypt: %q, %v", got, err)
			}
		})
	}
}

func TestPlantedPublicKey(t *testing.T) {
	s := softToken(t, "", nil)
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	// RSA: the only public key object is another key's.
	made, err := s.GenerateKey(KeySpec{RSABits: 2048, ID: []byte("rsa"), Label: "rsa"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.use(func(l *pkcs11.Lib) error {
		found, err := l.FindObjects(s.handle, Query{ID: []byte("rsa")}.template(pkcs11.CKOPublicKey, l), 10)
		for _, h := range found {
			if err == nil {
				err = l.DestroyObject(s.handle, h)
			}
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	publicRSA(t, s, "rsa", &other.PublicKey)
	if !softKeyRSA(t, s, "rsa").public.Equal(made.Public()) {
		t.Error("the public key object won over the private key's own modulus")
	}

	// EC: two public key objects that differ.
	if _, err := s.GenerateKey(KeySpec{Curve: P256, ID: []byte("ec"), Label: "ec"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Key(Query{ID: []byte("ec")}); err != nil {
		t.Fatal(err)
	}
	planted, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := planted.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	createObject(t, s, func(l *pkcs11.Lib) []pkcs11.Attribute {
		return []pkcs11.Attribute{l.Ulong(pkcs11.CKAClass, pkcs11.CKOPublicKey),
			l.Ulong(pkcs11.CKAKeyType, pkcs11.CKKEC), pkcs11.Bool(pkcs11.CKAToken, true),
			pkcs11.Bool(pkcs11.CKAPrivate, false), {Type: pkcs11.CKAID, Value: []byte("ec")},
			{Type: pkcs11.CKAECParams, Value: []byte{6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7}},
			{Type: pkcs11.CKAECPoint, Value: append([]byte{4, 65}, point.Bytes()...)}}
	})
	if _, err := s.Key(Query{ID: []byte("ec")}); !errors.Is(err, onecrypto.ErrWrongKey) {
		t.Errorf("two public keys for one private key: %v", err)
	}
}

// A public key object added under the ID of a private key does not win over
// the certificate with that ID.
func TestPlantedPublicKeyBesideCertificate(t *testing.T) {
	s := softToken(t, "", nil)
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	subject, err := pkix.ParseNameString("CN=card")
	if err != nil {
		t.Fatal(err)
	}
	root, err := pkix.CreateRoot(subject, caKey, time.Now().Add(-time.Hour), 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	id := []byte("ec")
	made, err := s.GenerateKey(KeySpec{Curve: P256, ID: id, Label: "ec"})
	if err != nil {
		t.Fatal(err)
	}
	info, err := pkix.NewPublicKeyInfo(made.Public())
	if err != nil {
		t.Fatal(err)
	}
	c, err := pkix.CreateCertificate(&pkix.CertificateTemplate{Subject: subject, PublicKey: info,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}, root, caKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ImportCertificate(c.Raw, "ec", id); err != nil {
		t.Fatal(err)
	}
	same := made.Public().(*ecdsa.PublicKey)
	expect := func(what string) {
		t.Helper()
		k, err := s.Key(Query{ID: id})
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if !same.Equal(k.Public()) {
			t.Fatalf("%s: another public key", what)
		}
	}
	expect("a public key object and a certificate that agree")

	// A card often holds no public key object, only the certificate.
	if err := s.use(func(l *pkcs11.Lib) error {
		found, err := l.FindObjects(s.handle, Query{ID: id}.template(pkcs11.CKOPublicKey, l), 10)
		for _, h := range found {
			if err == nil {
				err = l.DestroyObject(s.handle, h)
			}
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	expect("the certificate alone")

	planted, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := planted.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	createObject(t, s, func(l *pkcs11.Lib) []pkcs11.Attribute {
		return []pkcs11.Attribute{l.Ulong(pkcs11.CKAClass, pkcs11.CKOPublicKey),
			l.Ulong(pkcs11.CKAKeyType, pkcs11.CKKEC), pkcs11.Bool(pkcs11.CKAToken, true),
			pkcs11.Bool(pkcs11.CKAPrivate, false), {Type: pkcs11.CKAID, Value: id},
			{Type: pkcs11.CKAECParams, Value: []byte{6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7}},
			{Type: pkcs11.CKAECPoint, Value: append([]byte{4, 65}, point.Bytes()...)}}
	})
	if k, err := s.Key(Query{ID: id}); !errors.Is(err, onecrypto.ErrWrongKey) {
		t.Fatalf("a planted public key beside the certificate: %v, key %v", err, k)
	}
	if k, err := s.Key(Query{ID: id, PublicKey: same}); err != nil || !same.Equal(k.Public()) {
		t.Fatalf("with the public key in the query: %v", err)
	}
}

// GenerateKey gives the public key it made, not one found by the ID.
func TestGenerateKeyReusedID(t *testing.T) {
	s := softToken(t, "", nil)
	for _, spec := range []KeySpec{{RSABits: 2048}, {Curve: P256}, {Curve: Ed25519}} {
		spec.ID = []byte{byte(spec.Curve), 1}
		var previous crypto.PublicKey
		for range 3 {
			k, err := s.GenerateKey(spec)
			if err != nil {
				t.Fatal(err)
			}
			if same, ok := k.Public().(interface{ Equal(crypto.PublicKey) bool }); !ok || same.Equal(previous) {
				t.Fatalf("%+v: the public key of an older key", spec)
			}
			digest := sha256.Sum256(nil)
			opts := crypto.SignerOpts(crypto.SHA256)
			if spec.Curve == Ed25519 {
				opts = crypto.Hash(0)
			}
			if _, err := k.Sign(nil, digest[:], opts); err != nil {
				t.Fatal(err)
			}
			previous = k.Public()
		}
	}
}

// A public key that is not the private key's leaves the session usable.
func TestWrongPublicKeySize(t *testing.T) {
	s := softToken(t, "", nil)
	if _, err := s.GenerateKey(KeySpec{RSABits: 2048, ID: []byte("rsa")}); err != nil {
		t.Fatal(err)
	}
	small := &rsa.PublicKey{N: new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 1024), big.NewInt(1)), E: 65537}
	wrong, err := s.Key(Query{ID: []byte("rsa"), PublicKey: small})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(nil)
	if sig, err := wrong.Sign(nil, digest[:], crypto.SHA256); sig != nil || !errors.Is(err, onecrypto.ErrTampered) {
		t.Errorf("signing: %v", err)
	}
	if _, err := softKeyRSA(t, s, "rsa").Sign(nil, digest[:], crypto.SHA256); err != nil {
		t.Fatalf("after a failed signature: %v", err)
	}
	_, err = wrong.(*RSAKey).Decrypt(nil, make([]byte, 128), &rsa.PKCS1v15DecryptOptions{SessionKeyLen: 16})
	t.Logf("decryption with the wrong public key: %v", err)
	if _, err := softKeyRSA(t, s, "rsa").Sign(nil, digest[:], crypto.SHA256); err != nil {
		t.Fatalf("after a decryption with the wrong public key: %v", err)
	}
}

func TestSmallModulus(t *testing.T) {
	tiny := &rsa.PublicKey{N: new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 160), big.NewInt(1)), E: 65537}
	b := &softKey{rsa: softRSA}
	if _, err := newOSKey(tiny, b, &OSKeyOptions{}); !errors.Is(err, onecrypto.ErrUnsupported) || b.closedTimes != 1 {
		t.Errorf("a key of the system: %v, closed %d times", err, b.closedTimes)
	}
	_, err := FindOSKey(&x509.Certificate{Raw: []byte{0}, PublicKey: tiny}, &OSKeyOptions{StandInSecret: []byte("short")})
	if !errors.Is(err, onecrypto.ErrFormat) {
		t.Errorf("a short secret: %v", err)
	}

	s := softToken(t, "", nil)
	if _, err := s.GenerateKey(KeySpec{RSABits: 2048, ID: []byte("rsa")}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Key(Query{ID: []byte("rsa"), PublicKey: tiny}); !errors.Is(err, onecrypto.ErrUnsupported) {
		t.Errorf("a key of a token: %v", err)
	}
}
