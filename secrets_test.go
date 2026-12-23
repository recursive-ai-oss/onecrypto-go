package onecrypto_test

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/age"
	"recursiveai.org/go/onecrypto/argon2"
	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/camellia"
	"recursiveai.org/go/onecrypto/ccm"
	"recursiveai.org/go/onecrypto/chacha20poly1305"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/composite"
	"recursiveai.org/go/onecrypto/eax"
	"recursiveai.org/go/onecrypto/ed448"
	"recursiveai.org/go/onecrypto/inventory"
	"recursiveai.org/go/onecrypto/legacy"
	"recursiveai.org/go/onecrypto/lms"
	"recursiveai.org/go/onecrypto/minisign"
	"recursiveai.org/go/onecrypto/mldsa"
	"recursiveai.org/go/onecrypto/mlkem"
	"recursiveai.org/go/onecrypto/ocb"
	"recursiveai.org/go/onecrypto/ocsp"
	"recursiveai.org/go/onecrypto/online/acme"
	"recursiveai.org/go/onecrypto/online/cmp"
	"recursiveai.org/go/onecrypto/online/est"
	"recursiveai.org/go/onecrypto/online/scep"
	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/pkcs12"
	"recursiveai.org/go/onecrypto/pkcs8"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/signify"
	"recursiveai.org/go/onecrypto/slhdsa"
	"recursiveai.org/go/onecrypto/sshkey"
	"recursiveai.org/go/onecrypto/tsp"
	"recursiveai.org/go/onecrypto/x448"
	"recursiveai.org/go/onecrypto/xmldsig"
	"recursiveai.org/go/onecrypto/xmss"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// Printing or logging a value that holds a secret shows a name and nothing of
// its fields, whether it is passed by value or by pointer.
func TestFormattingHidesSecrets(t *testing.T) {
	seed := []byte("0123456789abcdef")
	aesBlock := must(aes.NewCipher(seed))
	signer := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	for _, c := range []struct {
		value any
		want  string
	}{
		{&mldsa.PrivateKey{}, "ML-DSA private key"},
		{mldsa.PrivateKey{}, "ML-DSA private key"},
		{&mlkem.DecapsulationKey{}, "ML-KEM decapsulation key"},
		{mlkem.DecapsulationKey{}, "ML-KEM decapsulation key"},
		{&composite.PrivateKey{}, "composite ML-DSA private key"},
		{composite.PrivateKey{}, "composite ML-DSA private key"},
		{&composite.DecapsulationKey{}, "composite ML-KEM decapsulation key"},
		{composite.DecapsulationKey{}, "composite ML-KEM decapsulation key"},
		{&pkcs8.PrivateKeyInfo{PrivateKey: seed, Raw: seed}, "pkcs8.PrivateKeyInfo"},
		{pkcs8.PrivateKeyInfo{PrivateKey: seed, Raw: seed}, "pkcs8.PrivateKeyInfo"},
		{ed448.NewKeyFromSeed(make([]byte, ed448.SeedSize)), "Ed448 private key"},
		{must(x448.NewPrivateKey(make([]byte, x448.PrivateKeySize))), "X448 private key"},
		{must(brainpool.GenerateKey(brainpool.P256r1(), nil)), "Brainpool private key"},
		{must(chacha20poly1305.New(make([]byte, chacha20poly1305.KeySize))), "ChaCha20-Poly1305"},
		{must(ocb.New(aesBlock)), "OCB"},
		{must(eax.New(aesBlock)), "EAX"},
		{must(camellia.NewCipher(seed)), "Camellia"},
		{must(legacy.NewCAST5(seed)), "legacy.CAST5"},
		{must(legacy.NewIDEA(seed)), "legacy.IDEA"},
		{must(legacy.NewRC2(seed, 128)), "legacy.RC2"},
		{must(legacy.NewTwofish(seed)), "legacy.Twofish"},
		{must(legacy.NewCFBDecrypter(must(legacy.NewIDEA(seed)), make([]byte, 8))), "legacy CFB stream"},
		{argon2.Params{Passes: 3, Memory: 64, Lanes: 1, Secret: seed, Data: seed}, "argon2id m=64 t=3 p=1"},
		{onecrypto.LoadOptions{Passphrase: seed}, "onecrypto.LoadOptions"},
		{&onecrypto.PrivateKey{Key: signer}, "onecrypto.PrivateKey"},
		{&sshkey.PrivateKey{Key: signer}, "sshkey.PrivateKey"},
		{&pkcs12.Secret{Value: seed}, "pkcs12.Secret"},
		{&minisign.PrivateKey{Signer: signer}, "minisign.PrivateKey"},
		{&signify.PrivateKey{Signer: signer}, "signify.PrivateKey"},
		{&pkix.Identity{PrivateKey: signer}, "pkix.Identity"},
		{&pkix.Authority{}, "pkix.Authority"},
		{&tsp.Authority{Signer: signer}, "tsp.Authority"},
		{&ocsp.Responder{Signer: signer}, "ocsp.Responder"},
		{&ocsp.RequestOptions{Signer: signer}, "ocsp.RequestOptions"},
		{xmldsig.Signer{Key: signer}, "xmldsig.Signer"},
		{cms.Signer{Key: signer}, "cms.Signer"},
		{&cms.Signer{Key: signer}, "cms.Signer"},
		{openpgp.Signer{PrivateKey: signer}, "openpgp.Signer"},
		{openpgp.DecryptionKey{Decrypter: must(rsa.GenerateKey(rand.Reader, 2048))}, "openpgp.DecryptionKey"},
		{age.SSHIdentity{}, "age.SSHIdentity"},
		{&acme.Client{Key: signer}, "acme.Client"},
		{acme.Config{Key: signer}, "acme.Config"},
		{acme.Certificate{Key: signer}, "acme.Certificate"},
		{acme.Request{Key: signer}, "acme.Request"},
		{cmp.Request{Key: signer}, "cmp.Request"},
		{est.PendingError{Key: signer}, "est.PendingError"},
		{scep.Transaction{}, "scep.Transaction"},
		{scep.PendingError{Key: signer}, "scep.PendingError"},
		{inventory.Request{Password: seed, NewPassphrase: seed}, "inventory.Request"},
		{&inventory.Options{Password: seed}, "inventory.Options"},
	} {
		for verb, want := range map[string]string{
			"%v": c.want, "%+v": c.want, "%#v": c.want, "%s": c.want,
			"%x": hex.EncodeToString([]byte(c.want)),
		} {
			if got := fmt.Sprintf(verb, c.value); got != want {
				// The output may hold the secret, so it is not printed.
				t.Errorf("%T formatted with %s is not %q", c.value, verb, want)
			}
		}
	}
}

// A signer given the options of another package would lose the context in
// them, so it refuses.
func TestSignRefusesForeignOptions(t *testing.T) {
	_, edKey, err := ed448.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		key crypto.Signer
		own crypto.SignerOpts
	}{
		"ed448":     {edKey, &ed448.Options{Context: "c"}},
		"mldsa":     {must(mldsa.GenerateKey(mldsa.MLDSA44())), &mldsa.Options{Context: "c"}},
		"slhdsa":    {must(slhdsa.GenerateKey(nil, slhdsa.SHA2_128f)), &slhdsa.Options{Context: "c"}},
		"lms":       {must(lms.GenerateKey(nil, lms.Params{Type: lms.SHA256_M32_H5, OTS: lms.SHA256_N32_W8}, &lms.MemoryStore{})), nil},
		"xmss":      {must(xmss.GenerateKey(nil, xmss.SHA2_10_192, &lms.MemoryStore{})), nil},
		"composite": {must(composite.GenerateKey(composite.MLDSA44_Ed25519_SHA512)), &composite.Options{Context: "c"}},
	} {
		for _, opts := range []crypto.SignerOpts{
			&ed25519.Options{Context: "protocol-A"}, &ed25519.Options{}, &rsa.PSSOptions{},
		} {
			if _, err := c.key.Sign(nil, []byte("m"), opts); !errors.Is(err, onecrypto.ErrUnsupported) {
				t.Errorf("%s with %T: got %v, want ErrUnsupported", name, opts, err)
			}
		}
		for _, opts := range []crypto.SignerOpts{nil, crypto.Hash(0), c.own} {
			if _, err := c.key.Sign(nil, []byte("m"), opts); err != nil {
				t.Errorf("%s with %T: %v", name, opts, err)
			}
		}
	}
}

// The output of an AEAD over its additional data would change what is
// authenticated, so it panics.
func TestAEADRefusesOutputOverAdditionalData(t *testing.T) {
	block := must(aes.NewCipher(make([]byte, 16)))
	for name, a := range map[string]cipher.AEAD{
		"chacha20poly1305": must(chacha20poly1305.New(make([]byte, chacha20poly1305.KeySize))),
		"ocb":              must(ocb.New(block)),
		"eax":              must(eax.New(block)),
		"ccm":              must(ccm.New(block)),
	} {
		nonce := make([]byte, a.NonceSize())
		sealed := a.Seal(nil, nonce, make([]byte, 32), nil)
		// The additional data starts where the output does, or inside it.
		for _, at := range []int{0, 8} {
			buf := make([]byte, 128)
			ad := buf[at : at+16]
			for what, f := range map[string]func(){
				"Seal": func() { a.Seal(buf[:0], nonce, make([]byte, 32), ad) },
				"Open": func() { a.Open(buf[:0], nonce, sealed, ad) },
			} {
				func() {
					defer func() {
						if recover() == nil {
							t.Errorf("%s %s with additional data at %d: no panic", name, what, at)
						}
					}()
					f()
				}()
			}
		}
		// Additional data beside the output is left alone.
		buf := make([]byte, 128)
		a.Seal(buf[:0], nonce, make([]byte, 32), buf[64:80])
	}
}
