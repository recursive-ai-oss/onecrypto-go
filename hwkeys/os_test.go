package hwkeys

import (
	"bytes"
	"cmp"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"errors"
	"io/fs"
	"math/big"
	"runtime"
	"slices"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto"
)

// softKey stands for a key of an operating system, so that what is done around
// one is tested on every system.
type softKey struct {
	rsa   *rsa.PrivateKey
	ec    *ecdsa.PrivateKey
	noRaw bool
	// noSign is a key that only decrypts.
	noSign   bool
	fixedPSS bool
	agrees   bool
	// fail, when set, answers every private operation.
	fail error
	// failSign, when set, answers every signature.
	failSign error
	// spoil alters every signature.
	spoil       bool
	calls       []osPadding
	closedTimes int
}

func (b *softKey) supports(s osScheme) bool {
	if b.noSign && (s.padding == osPKCS1v15 || s.padding == osPSS) {
		return false
	}
	switch s.padding {
	case osPKCS1v15, osPSS, osDecryptPKCS1v15, osOAEP:
		return b.rsa != nil
	case osRaw:
		return b.rsa != nil && !b.noRaw
	case osECDSA:
		return b.ec != nil && !b.agrees
	case osECDH:
		return b.ec != nil && b.agrees
	}
	return false
}

func (b *softKey) anySalt() bool { return !b.fixedPSS }

func (b *softKey) sign(s osScheme, digest []byte) (sig []byte, err error) {
	b.calls = append(b.calls, s.padding)
	if err := cmp.Or(b.fail, b.failSign); err != nil {
		return nil, err
	}
	switch s.padding {
	case osPKCS1v15:
		sig, err = rsa.SignPKCS1v15(rand.Reader, b.rsa, s.hash, digest)
	case osPSS:
		sig, err = rsa.SignPSS(rand.Reader, b.rsa, s.hash, digest, &rsa.PSSOptions{SaltLength: s.salt})
	default:
		sig, err = ecdsa.SignASN1(rand.Reader, b.ec, digest)
	}
	if b.spoil {
		sig[len(sig)-1] ^= 1
	}
	return sig, err
}

func (b *softKey) decrypt(s osScheme, ciphertext []byte) ([]byte, error) {
	b.calls = append(b.calls, s.padding)
	if b.fail != nil {
		return nil, b.fail
	}
	switch s.padding {
	case osRaw:
		// The leading zeros are dropped, as some providers do.
		return new(big.Int).Exp(new(big.Int).SetBytes(ciphertext), b.rsa.D, b.rsa.N).Bytes(), nil
	case osDecryptPKCS1v15:
		return rsa.DecryptPKCS1v15(nil, b.rsa, ciphertext)
	}
	return rsa.DecryptOAEP(s.hash.New(), nil, b.rsa, ciphertext, nil)
}

func (b *softKey) agree(peer []byte) ([]byte, error) {
	b.calls = append(b.calls, osECDH)
	if b.fail != nil {
		return nil, b.fail
	}
	private, err := b.ec.ECDH()
	if err != nil {
		return nil, err
	}
	public, err := private.Curve().NewPublicKey(peer)
	if err != nil {
		return nil, err
	}
	return private.ECDH(public)
}

func (b *softKey) close() { b.closedTimes++ }

var softRSA = func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
}()

func open(t *testing.T, public crypto.PublicKey, b osBackend) OSKey {
	t.Helper()
	k, err := newOSKey(public, b, &OSKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestOSKeySign(t *testing.T) {
	digest := sha256.Sum256([]byte("message"))
	soft := &softKey{rsa: softRSA}
	k := open(t, &softRSA.PublicKey, soft)
	for _, opts := range []crypto.SignerOpts{crypto.SHA256,
		&rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: rsa.PSSSaltLengthEqualsHash},
		&rsa.PSSOptions{Hash: crypto.SHA256}} {
		sig, err := k.Sign(nil, digest[:], opts)
		if err != nil {
			t.Fatal(err)
		}
		if p, ok := opts.(*rsa.PSSOptions); ok {
			err = rsa.VerifyPSS(&softRSA.PublicKey, crypto.SHA256, digest[:], sig, p)
		} else {
			err = rsa.VerifyPKCS1v15(&softRSA.PublicKey, crypto.SHA256, digest[:], sig)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	soft.fixedPSS = true
	if !k.Supports(&rsa.PSSOptions{Hash: crypto.SHA256}) || k.Supports(&rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: 20}) {
		t.Error("a provider with one salt length")
	}
	if _, err := k.Sign(nil, digest[:20], crypto.SHA256); !errors.Is(err, onecrypto.ErrUnsupported) {
		t.Errorf("short digest: %v", err)
	}
	soft.spoil = true
	if sig, err := k.Sign(nil, digest[:], crypto.SHA256); sig != nil || !errors.Is(err, onecrypto.ErrTampered) {
		t.Errorf("a wrong signature was released: %v", err)
	}
	for range 2 {
		if err := k.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if soft.closedTimes != 1 {
		t.Errorf("released %d times", soft.closedTimes)
	}
	calls := len(soft.calls)
	if _, err := k.Sign(nil, digest[:], crypto.SHA256); !errors.Is(err, errOSClosed) || k.Supports(crypto.SHA256) {
		t.Errorf("closed: %v", err)
	}
	if len(soft.calls) != calls {
		t.Error("a closed key was used")
	}

	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		private, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		e := open(t, &private.PublicKey, &softKey{ec: private})
		long := sha512.Sum512([]byte("message"))
		sig, err := e.Sign(nil, long[:], crypto.SHA512)
		if err != nil || !ecdsa.VerifyASN1(&private.PublicKey, long[:], sig) {
			t.Fatalf("%s: %v", curve.Params().Name, err)
		}
	}
}

func TestOSKeyDecrypt(t *testing.T) {
	public := &softRSA.PublicKey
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
	for _, noRaw := range []bool{false, true} {
		// A key without raw RSA has no stand-in unless it is given the secret.
		opts := &OSKeyOptions{}
		if noRaw {
			opts.StandInSecret = bytes.Repeat([]byte{7}, 32)
		}
		openKey := func(b *softKey) *OSRSAKey {
			k, err := newOSKey(public, b, opts)
			if err != nil {
				t.Fatal(err)
			}
			return k.(*OSRSAKey)
		}
		soft := &softKey{rsa: softRSA, noRaw: noRaw}
		k := openKey(soft)
		for _, c := range []struct {
			ciphertext []byte
			opts       crypto.DecrypterOpts
		}{{good, nil}, {good, session}, {oaep, &rsa.OAEPOptions{Hash: crypto.SHA256}}} {
			if got, err := k.Decrypt(nil, c.ciphertext, c.opts); err != nil || !bytes.Equal(got, message) {
				t.Fatalf("noRaw %v: %v", noRaw, err)
			}
		}
		// Bad padding with a session key length: a stand-in, the same each
		// time and for another object of the same key.
		first, err := k.Decrypt(nil, bad, session)
		if err != nil || len(first) != len(message) || bytes.Equal(first, message) {
			t.Fatalf("noRaw %v: %v", noRaw, err)
		}
		second, _ := openKey(&softKey{rsa: softRSA, noRaw: noRaw}).Decrypt(nil, bad, session)
		if !bytes.Equal(first, second) {
			t.Errorf("noRaw %v: the stand-in changed", noRaw)
		}
		for _, opts := range []crypto.DecrypterOpts{nil, &rsa.OAEPOptions{Hash: crypto.SHA256}} {
			_, err := k.Decrypt(nil, bad, opts)
			if err != errDecryption || errors.Is(err, onecrypto.ErrKeyUnavailable) {
				t.Errorf("noRaw %v: %v", noRaw, err)
			}
		}
		// The system fails once it has the ciphertext: it says nothing.
		soft.fail = &Error{Reason: Device, Err: errors.New("telling")}
		if _, err := k.Decrypt(nil, good, nil); err != errDecryption {
			t.Errorf("noRaw %v: %v", noRaw, err)
		}
		k.Close()
		if _, err := k.Decrypt(nil, good, nil); !errors.Is(err, onecrypto.ErrKeyUnavailable) {
			t.Errorf("closed: %v", err)
		}
	}
}

// A key that neither signs nor decrypts without padding is given no ciphertext
// for a session key, and is not used at all.
func TestOSKeyWithoutRepeatableSecret(t *testing.T) {
	public := &softRSA.PublicKey
	message := []byte("0123456789abcdef")
	ciphertext, err := rsa.EncryptPKCS1v15(rand.Reader, public, message)
	if err != nil {
		t.Fatal(err)
	}
	session := &rsa.PKCS1v15DecryptOptions{SessionKeyLen: len(message)}
	soft := &softKey{rsa: softRSA, noRaw: true, noSign: true}
	k := open(t, public, soft).(*OSRSAKey)
	for range 2 {
		_, err = k.Decrypt(nil, ciphertext, session)
		if !errors.Is(err, onecrypto.ErrPolicy) || !errors.Is(err, onecrypto.ErrKeyUnavailable) ||
			!strings.Contains(err.Error(), "OSKeyOptions.StandInSecret") {
			t.Fatalf("without a secret: %v", err)
		}
	}
	if len(soft.calls) != 0 {
		t.Errorf("the key was used: %v", soft.calls)
	}
	if got, err := k.Decrypt(nil, ciphertext, nil); err != nil || !bytes.Equal(got, message) {
		t.Fatalf("without a session key length: %v", err)
	}
	with, err := newOSKey(public, &softKey{rsa: softRSA, noRaw: true, noSign: true},
		&OSKeyOptions{StandInSecret: bytes.Repeat([]byte{7}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := with.(*OSRSAKey).Decrypt(nil, ciphertext, session); err != nil || !bytes.Equal(got, message) {
		t.Fatalf("with a secret: %v", err)
	}
}

// A key that signs but has no raw RSA gets no secret from its signature, which
// others may be able to ask it for. The signature is made only so that a window
// shows before the ciphertext is sent.
func TestOSKeySignatureIsNoSecret(t *testing.T) {
	public := &softRSA.PublicKey
	message := []byte("0123456789abcdef")
	ciphertext, err := rsa.EncryptPKCS1v15(rand.Reader, public, message)
	if err != nil {
		t.Fatal(err)
	}
	session := &rsa.PKCS1v15DecryptOptions{SessionKeyLen: len(message)}
	soft := &softKey{rsa: softRSA, noRaw: true}
	_, err = open(t, public, soft).(*OSRSAKey).Decrypt(nil, ciphertext, session)
	if !errors.Is(err, onecrypto.ErrPolicy) || !errors.Is(err, onecrypto.ErrKeyUnavailable) {
		t.Errorf("without a secret: %v", err)
	}
	if !slices.Equal(soft.calls, []osPadding{osPKCS1v15}) {
		t.Errorf("calls %v", soft.calls)
	}

	opts := &OSKeyOptions{StandInSecret: bytes.Repeat([]byte{7}, 32)}
	for what, c := range map[string]struct {
		fail  error
		stops error
	}{
		"signs":   {nil, nil},
		"device":  {&Error{Reason: Device}, nil},
		"refused": {&Error{Reason: Algorithm}, nil},
		"window":  {&Error{Reason: PromptRequired}, ErrPromptRequired},
		"locked":  {&Error{Reason: PINLocked}, onecrypto.ErrPassphrase},
	} {
		soft := &softKey{rsa: softRSA, noRaw: true, failSign: c.fail}
		k, err := newOSKey(public, soft, opts)
		if err != nil {
			t.Fatal(err)
		}
		got, err := k.(*OSRSAKey).Decrypt(nil, ciphertext, session)
		if c.stops != nil {
			if !errors.Is(err, c.stops) || !errors.Is(err, onecrypto.ErrKeyUnavailable) ||
				!slices.Equal(soft.calls, []osPadding{osPKCS1v15}) {
				t.Errorf("%s: %v, calls %v", what, err, soft.calls)
			}
		} else if err != nil || !bytes.Equal(got, message) {
			t.Errorf("%s: %v", what, err)
		}
	}
}

func TestOSKeyNeedsAWindow(t *testing.T) {
	ciphertext, err := rsa.EncryptPKCS1v15(rand.Reader, &softRSA.PublicKey, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	prompt := &Error{Reason: PromptRequired}
	soft := &softKey{rsa: softRSA, fail: prompt}
	k := open(t, &softRSA.PublicKey, soft).(*OSRSAKey)
	for _, opts := range []crypto.DecrypterOpts{nil, &rsa.OAEPOptions{Hash: crypto.SHA256}} {
		_, err := k.Decrypt(nil, ciphertext, opts)
		if !errors.Is(err, ErrPromptRequired) || !errors.Is(err, onecrypto.ErrKeyUnavailable) {
			t.Errorf("%v", err)
		}
	}
	// Only the fixed block was sent, and nothing was remembered.
	if len(soft.calls) != 2 || k.probed {
		t.Errorf("calls %v", soft.calls)
	}
	digest := sha256.Sum256(nil)
	if _, err := k.Sign(nil, digest[:], crypto.SHA256); !errors.Is(err, ErrPromptRequired) {
		t.Errorf("%v", err)
	}
}

func TestOSKeyAgree(t *testing.T) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	soft := &softKey{ec: private, agrees: true}
	k := open(t, &private.PublicKey, soft).(*OSECKey)
	public, err := private.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	want, err := peer.ECDH(public)
	if err != nil {
		t.Fatal(err)
	}
	soft.fail = &Error{Reason: PromptRequired}
	if _, err := k.SharedSecret(peer.PublicKey().Bytes()); !errors.Is(err, ErrPromptRequired) ||
		!errors.Is(err, onecrypto.ErrKeyUnavailable) {
		t.Errorf("%v", err)
	}
	soft.fail = nil
	got, err := k.SharedSecret(peer.PublicKey().Bytes())
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal(err)
	}
	if _, err := k.SharedSecret([]byte{4, 1, 2}); !errors.Is(err, onecrypto.ErrFormat) {
		t.Errorf("bad point: %v", err)
	}
	soft.fail = &Error{Reason: Device}
	if _, err := k.SharedSecret(peer.PublicKey().Bytes()); err != errDecryption {
		t.Errorf("%v", err)
	}
	signing := open(t, &private.PublicKey, &softKey{ec: private}).(*OSECKey)
	if _, err := signing.SharedSecret(peer.PublicKey().Bytes()); !errors.Is(err, onecrypto.ErrKeyUnavailable) {
		t.Errorf("signing key: %v", err)
	}
}

// The OS counterpart of the refusals: a sentinel, and SupportsDecryption that
// agrees with Decrypt.
func TestOSKeyStandInSupport(t *testing.T) {
	public := &softRSA.PublicKey
	ciphertext, err := rsa.EncryptPKCS1v15(rand.Reader, public, []byte("0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	session := &rsa.PKCS1v15DecryptOptions{SessionKeyLen: 16}
	for _, c := range []struct {
		noRaw    bool
		secret   []byte
		supports bool
	}{{false, nil, true}, {true, nil, false}, {true, bytes.Repeat([]byte{7}, 32), true}} {
		k, err := newOSKey(public, &softKey{rsa: softRSA, noRaw: c.noRaw}, &OSKeyOptions{StandInSecret: c.secret})
		if err != nil {
			t.Fatal(err)
		}
		rsaKey := k.(*OSRSAKey)
		// Before the key was ever used, and after.
		for range 2 {
			if got := rsaKey.SupportsDecryption(session); got != c.supports {
				t.Errorf("%+v: SupportsDecryption %v", c, got)
			}
			if !rsaKey.SupportsDecryption(&rsa.PKCS1v15DecryptOptions{}) {
				t.Errorf("%+v: without a session key length", c)
			}
			_, err := rsaKey.Decrypt(nil, ciphertext, session)
			if c.supports && err != nil || !c.supports && !errors.Is(err, ErrStandInSecretRequired) {
				t.Errorf("%+v: %v", c, err)
			}
		}
	}
}

func TestOSKeyClosed(t *testing.T) {
	k, err := newOSKey(&softRSA.PublicKey, &softKey{rsa: softRSA, noRaw: true},
		&OSKeyOptions{StandInSecret: bytes.Repeat([]byte{7}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	rsaKey := k.(*OSRSAKey)
	ciphertext, err := rsa.EncryptPKCS1v15(rand.Reader, &softRSA.PublicKey, []byte("0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rsaKey.Decrypt(nil, ciphertext, &rsa.PKCS1v15DecryptOptions{SessionKeyLen: 16}); err != nil {
		t.Fatal(err)
	}
	configured, derived := rsaKey.opts.StandInSecret, rsaKey.standIn
	if err := k.Close(); err != nil {
		t.Fatal(err)
	}
	zero := make([]byte, 32)
	if !bytes.Equal(configured, zero) || !bytes.Equal(derived, zero) {
		t.Error("Close left a secret")
	}
	digest := sha256.Sum256(nil)
	_, err = k.Sign(nil, digest[:], crypto.SHA256)
	if !errors.Is(err, fs.ErrClosed) || !errors.Is(err, onecrypto.ErrKeyUnavailable) || errors.Is(err, onecrypto.ErrWrongKey) {
		t.Errorf("Sign after Close: %v", err)
	}
}

func TestErrorText(t *testing.T) {
	err := &Error{Reason: PromptRequired, Function: "NCryptSignHash", Code: 0x80090022, Err: errors.New("NTE_SILENT_CONTEXT")}
	if text := err.Error(); strings.Count(text, "hwkeys:") != 1 || !strings.HasSuffix(text, "(set OSKeyOptions.AllowPrompt)") {
		t.Error(text)
	}
	if !errors.Is(err, ErrPromptRequired) || !errors.Is(err, onecrypto.ErrPassphrase) || errors.Is(err, ErrKeyNotFound) {
		t.Error("categories of a prompt")
	}
	for r := Unavailable; r <= Argument; r++ {
		if strings.HasPrefix(r.String(), "reason ") || r.String() == "" {
			t.Errorf("reason %d has no name", r)
		}
	}
}

func TestFieldsThatMeanNothing(t *testing.T) {
	cert := &x509.Certificate{Raw: []byte{0x30, 0}, PublicKey: &softRSA.PublicKey}
	_, find := FindOSKey(cert, &OSKeyOptions{Provider: "p"})
	_, open := OpenCNGKey("name", &OSKeyOptions{Store: "MY"})
	_, list := OSCertificates(&OSKeyOptions{Provider: "p"})
	for what, err := range map[string]error{"FindOSKey": find, "OpenCNGKey": open, "OSCertificates": list} {
		if !errors.Is(err, onecrypto.ErrUnsupported) {
			t.Errorf("%s: %v", what, err)
		}
	}
	if runtime.GOOS == "linux" {
		if _, err := OSCertificates(nil); !errors.Is(err, onecrypto.ErrUnsupported) {
			t.Errorf("OSCertificates: %v", err)
		}
	}
}
