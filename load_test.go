package onecrypto_test

import (
	"bytes"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/policy"
)

func fixture(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestLoad(t *testing.T) {
	bundle := bytes.Join([][]byte{
		fixture(t, "pkcs8/testdata/p256.dek.pem"),
		pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: fixture(t, "pkcs8/testdata/p256.pbkdf2.der")}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixture(t, "pkcs12/testdata/leaf.der")}),
		fixture(t, "sshkey/testdata/enc-aes256-ctr"),
	}, []byte("text between blocks\n"))
	asked := 0
	got, err := onecrypto.Load(bundle, &onecrypto.LoadOptions{PassphraseFunc: func(string) ([]byte, error) {
		asked++
		return []byte("secret"), nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.PrivateKeys) != 3 || len(got.Certificates) != 1 || asked != 1 {
		t.Errorf("%d keys, %d certificates, asked %d times", len(got.PrivateKeys), len(got.Certificates), asked)
	}
	for _, name := range []string{
		"pkcs8/testdata/rsa.key.der", "pkcs8/testdata/rsa.pkcs1.der", "pkcs8/testdata/p256.sec1.der",
		"pkcs8/testdata/x448.key.der", "pkcs8/testdata/ed448.pub.der", "pkcs12/testdata/leaf.der",
		"sshkey/testdata/ed25519", "sshkey/testdata/rsa.pub", "sshkey/testdata/rsa.rfc4716",
		"sshkey/testdata/ecdsa-cert.pub",
	} {
		if _, err := onecrypto.Load(fixture(t, name), nil); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	p12, err := onecrypto.Load(fixture(t, "pkcs12/testdata/openssl-default.p12"), &onecrypto.LoadOptions{Passphrase: []byte("secret")})
	if err != nil || len(p12.PrivateKeys) != 1 || p12.PrivateKeys[0].Certificate == nil {
		t.Errorf("PKCS #12: %v", err)
	}
}

func TestLoadRefuses(t *testing.T) {
	cert := fixture(t, "pkcs12/testdata/leaf.der")
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})
	encrypted := pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: fixture(t, "pkcs8/testdata/p256.pbkdf2.der")})
	for name, c := range map[string]struct {
		data []byte
		want error
	}{
		"empty":              {nil, onecrypto.ErrFormat},
		"text":               {[]byte("hello there\n"), onecrypto.ErrFormat},
		"trailing":           {append(bytes.Clone(cert), 1), onecrypto.ErrFormat},
		"truncated":          {cert[:40], onecrypto.ErrFormat},
		"bad second block":   {append(bytes.Clone(block), "-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----\n"...), onecrypto.ErrFormat},
		"bad first block":    {append([]byte("-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----\n"), block...), onecrypto.ErrFormat},
		"mislabelled":        {pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: cert}), onecrypto.ErrFormat},
		"other label":        {pem.EncodeToMemory(&pem.Block{Type: "PGP MESSAGE", Bytes: cert}), onecrypto.ErrUnsupported},
		"no passphrase":      {encrypted, onecrypto.ErrPassphrase},
		"too many encrypted": {bytes.Repeat(encrypted, 17), onecrypto.ErrLimit},
	} {
		opts := &onecrypto.LoadOptions{}
		if name == "too many encrypted" {
			opts.Passphrase = []byte("secret")
		}
		got, err := onecrypto.Load(c.data, opts)
		var le *onecrypto.LoadError
		if got != nil || !errors.Is(err, c.want) || !errors.As(err, &le) || len(le.Considered) == 0 {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func FuzzLoad(f *testing.F) {
	for _, name := range []string{
		"pkcs8/testdata/p256.dek.pem", "pkcs8/testdata/p256.pbkdf2.der", "pkcs12/testdata/openssl-default.p12",
		"pkcs12/testdata/leaf.der", "sshkey/testdata/enc-aes256-ctr", "sshkey/testdata/rsa.rfc4716",
		"sshkey/testdata/ecdsa-cert.pub",
	} {
		f.Add(fixture(f, name))
	}
	opts := &onecrypto.LoadOptions{Passphrase: []byte("secret"), Limits: policy.Limits{
		MaxContentSize: 1 << 16, MaxPBKDF2Iterations: 8192, MaxScryptWork: 1 << 14, MaxBcryptRounds: 4}}
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := onecrypto.Load(data, opts)
		if (got == nil) == (err == nil) {
			t.Fatal("a result and an error, or neither")
		}
	})
}

func ExampleLoad() {
	data, err := os.ReadFile("pkcs12/testdata/openssl-default.p12")
	if err != nil {
		fmt.Println(err)
		return
	}
	loaded, err := onecrypto.Load(data, &onecrypto.LoadOptions{Passphrase: []byte("secret")})
	if err != nil {
		fmt.Println(err)
		return
	}
	key := loaded.PrivateKeys[0]
	_, canSign := key.Signer()
	fmt.Println(key.FriendlyName, canSign, key.Certificate.Subject)
	// Output: friendly true CN=leaf
}
