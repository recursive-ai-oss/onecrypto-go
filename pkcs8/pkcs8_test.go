package pkcs8_test

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/ed448"
	"recursiveai.org/go/onecrypto/pkcs8"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/scrypt"
	"recursiveai.org/go/onecrypto/x448"
)

func read(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var keyTypes = []string{"rsa", "p256", "p384", "ed25519", "ed448", "x25519", "x448", "bp256"}

func TestKeys(t *testing.T) {
	for _, name := range keyTypes {
		data := read(t, name+".key.der")
		k, err := pkcs8.Parse(data, policy.Limits{})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		spki, err := k.MarshalPublicKey()
		if err != nil || !bytes.Equal(spki, read(t, name+".pub.der")) {
			t.Fatalf("%s: public key: %v", name, err)
		}
		key, err := k.Key()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		out, err := pkcs8.Marshal(key)
		if err != nil || !bytes.Equal(out, data) {
			t.Errorf("%s: Marshal differs from OpenSSL: %v", name, err)
		}
		v2, err := pkcs8.New(key, true)
		if err != nil || v2.Version != 1 || v2.PublicKey == nil {
			t.Errorf("%s: New with public key: %v", name, err)
		}
	}
}

func TestRFC8410(t *testing.T) {
	block, _ := pem.Decode(read(t, "rfc8410-public.pem"))
	for _, name := range []string{"rfc8410-private.pem", "rfc8410-private-v2.pem"} {
		k, err := pkcs8.ParsePEM(read(t, name), nil, policy.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		if name == "rfc8410-private-v2.pem" {
			if k.Version != 1 || len(k.Attributes) != 1 || !bytes.Equal(k.PublicKey, block.Bytes[len(block.Bytes)-32:]) {
				t.Errorf("%s: version %d, %d attributes", name, k.Version, len(k.Attributes))
			}
		}
		// The private-key examples are of the key whose public key is shown.
		spki, err := k.MarshalPublicKey()
		if err != nil || !bytes.Equal(spki, block.Bytes) {
			t.Errorf("%s: public key: %v", name, err)
		}
	}
}

func TestOpenSSLForms(t *testing.T) {
	want := read(t, "p256.key.der")
	for _, name := range []string{"p256.pbkdf2.der", "p256.scrypt.der", "p256.3des.der"} {
		data := read(t, name)
		k, err := pkcs8.Decrypt(data, []byte("secret"), policy.Limits{})
		if err != nil || !bytes.Equal(k.Raw, want) {
			t.Fatalf("%s: %v", name, err)
		}
		for _, bad := range [][]byte{[]byte("Secret"), {}} {
			_, err := pkcs8.Decrypt(data, bad, policy.Limits{})
			wrongOrDamaged(t, name, err)
		}
		altered := bytes.Clone(data)
		altered[len(altered)-1] ^= 1
		_, err = pkcs8.Decrypt(altered, []byte("secret"), policy.Limits{})
		wrongOrDamaged(t, name, err)
		if _, err := pkcs8.Decrypt(data, nil, policy.Limits{}); !errors.Is(err, onecrypto.ErrPassphrase) {
			t.Errorf("%s: no password: %v", name, err)
		}
		for i := range data {
			if _, err := pkcs8.Decrypt(data[:i], []byte("secret"), policy.Limits{}); !errors.Is(err, onecrypto.ErrFormat) {
				t.Fatalf("%s truncated at %d: %v", name, i, err)
			}
		}
	}
	k, err := pkcs8.ParsePEM(read(t, "p256.dek.pem"), []byte("secret"), policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	a, _ := k.MarshalPublicKey()
	if !bytes.Equal(a, read(t, "p256.pub.der")) {
		t.Error("DEK-Info: wrong key")
	}
	_, err = pkcs8.ParsePEM(read(t, "p256.dek.pem"), []byte("wrong"), policy.Limits{})
	wrongOrDamaged(t, "DEK-Info", err)

	for name, convert := range map[string]func([]byte, policy.Limits) (*pkcs8.PrivateKeyInfo, error){
		"p256.sec1.der": pkcs8.FromSEC1, "rsa.pkcs1.der": pkcs8.FromPKCS1,
	} {
		k, err := convert(read(t, name), policy.Limits{})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := k.Key(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func wrongOrDamaged(t *testing.T, name string, err error) {
	t.Helper()
	if !errors.Is(err, onecrypto.ErrPassphrase) || !errors.Is(err, onecrypto.ErrTampered) {
		t.Errorf("%s: got %v", name, err)
	}
}

func TestEncrypt(t *testing.T) {
	plain := read(t, "ed25519.key.der")
	for _, opts := range []*pkcs8.EncryptOptions{
		{Iterations: 1000},
		{Iterations: 1000, Cipher: pkcs8.AES128GCM, PRF: crypto.SHA512},
		{Scrypt: &scrypt.Params{N: 1024, R: 8, P: 1}, Cipher: pkcs8.AES192CBC},
	} {
		enc, err := pkcs8.Encrypt(plain, []byte("pw"), opts)
		if err != nil {
			t.Fatal(err)
		}
		k, err := pkcs8.Decrypt(enc, []byte("pw"), policy.Limits{})
		if err != nil || !bytes.Equal(k.Raw, plain) {
			t.Fatalf("%+v: %v", opts, err)
		}
		if !pkcs8.IsEncrypted(enc) || pkcs8.IsEncrypted(plain) {
			t.Error("IsEncrypted")
		}
	}
	for _, opts := range []*pkcs8.EncryptOptions{{Cipher: "des-ede3-cbc"}, {Iterations: 999}} {
		if _, err := pkcs8.Encrypt(plain, []byte("pw"), opts); err == nil {
			t.Errorf("%+v accepted", opts)
		}
	}
}

func TestLimits(t *testing.T) {
	data := read(t, "p256.pbkdf2.der")
	for _, l := range []policy.Limits{
		{MaxPBKDF2Iterations: 2047}, {MaxSaltSize: 4}, {MaxContentSize: 64},
	} {
		if _, err := pkcs8.Decrypt(data, []byte("secret"), l); !errors.Is(err, onecrypto.ErrLimit) {
			t.Errorf("%+v: %v", l, err)
		}
	}
	s := read(t, "p256.scrypt.der")
	for _, l := range []policy.Limits{{MaxScryptWork: 8191}, {MaxKDFMemory: 1 << 19}} {
		if _, err := pkcs8.Decrypt(s, []byte("secret"), l); !errors.Is(err, onecrypto.ErrLimit) {
			t.Errorf("%+v: %v", l, err)
		}
	}
}

func TestOwnCurves(t *testing.T) {
	_, ed, _ := ed448.GenerateKey(rand.Reader)
	x, _ := x448.GenerateKey(rand.Reader)
	b, _ := brainpool.GenerateKey(brainpool.P512r1(), rand.Reader)
	for _, key := range []crypto.PrivateKey{ed, x, b} {
		enc, err := pkcs8.Marshal(key)
		if err != nil {
			t.Fatal(err)
		}
		got, err := pkcs8.ParsePrivateKey(enc, policy.Limits{})
		if err != nil || !got.(interface{ Equal(crypto.PrivateKey) bool }).Equal(key) {
			t.Fatalf("%T: %v", key, err)
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, name := range keyTypes {
		f.Add(read(f, name+".key.der"))
	}
	f.Add(read(f, "p256.pbkdf2.der"))
	f.Add(read(f, "p256.dek.pem"))
	f.Add(read(f, "p256.sec1.der"))
	f.Add(read(f, "rsa.pkcs1.der"))
	for _, name := range []string{"mldsa-seed", "mldsa-both", "mlkem-seed", "mlkem-expanded"} {
		f.Add(read(f, name+".der"))
	}
	// Small costs keep each run short.
	o := policy.Limits{MaxContentSize: 1 << 16, MaxPBKDF2Iterations: 2048, MaxScryptWork: 1 << 14}
	f.Fuzz(func(t *testing.T, data []byte) {
		pkcs8.Decrypt(data, []byte("secret"), o)
		pkcs8.ParsePEM(data, []byte("secret"), o)
		for _, parse := range []func([]byte, policy.Limits) (*pkcs8.PrivateKeyInfo, error){pkcs8.Parse, pkcs8.FromPKCS1, pkcs8.FromSEC1, pkcs8.FromDSA} {
			k, err := parse(data, o)
			if err != nil {
				continue
			}
			again, err := pkcs8.Parse(k.Raw, policy.Limits{})
			if err != nil || !bytes.Equal(again.Raw, k.Raw) {
				t.Fatal("accepted key does not parse again")
			}
			k.MarshalPublicKey()
		}
	})
}

func ExampleEncrypt() {
	_, key, _ := ed448.GenerateKey(rand.Reader)
	plain, err := pkcs8.Marshal(key)
	if err != nil {
		fmt.Println(err)
		return
	}
	encrypted, err := pkcs8.Encrypt(plain, []byte("correct horse"), nil)
	if err != nil {
		fmt.Println(err)
		return
	}
	info, err := pkcs8.Decrypt(encrypted, []byte("correct horse"), policy.Limits{})
	if err != nil {
		fmt.Println(err)
		return
	}
	read, err := info.Key()
	fmt.Printf("%T %v\n", read, err)
	// Output: ed448.PrivateKey <nil>
}
