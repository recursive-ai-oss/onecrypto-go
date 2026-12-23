package pkcs8_test

import (
	"crypto"
	"errors"
	"slices"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/pkcs8"
	"recursiveai.org/go/onecrypto/policy"
)

func names(list []policy.Decision) []string {
	var out []string
	for _, d := range list {
		out = append(out, string(d.Algorithm))
	}
	slices.Sort(out)
	return out
}

func TestEncryptNilPassword(t *testing.T) {
	plain := read(t, "p256.key.der")
	if _, err := pkcs8.Encrypt(plain, nil, nil); !errors.Is(err, onecrypto.ErrPassphrase) {
		t.Error("nil password:", err)
	}
	if _, err := pkcs8.Encrypt(plain, []byte{}, &pkcs8.EncryptOptions{Iterations: 10_000}); err != nil {
		t.Error("empty password:", err)
	}
}

func TestProtectionWarnings(t *testing.T) {
	parse := func(name string) func() (*pkcs8.PrivateKeyInfo, error) {
		return func() (*pkcs8.PrivateKeyInfo, error) {
			return pkcs8.Decrypt(read(t, name), []byte("secret"), policy.Limits{})
		}
	}
	write := func(o pkcs8.EncryptOptions) func() (*pkcs8.PrivateKeyInfo, error) {
		return func() (*pkcs8.PrivateKeyInfo, error) {
			b, err := pkcs8.Encrypt(read(t, "p256.key.der"), []byte("secret"), &o)
			if err != nil {
				return nil, err
			}
			return pkcs8.Decrypt(b, []byte("secret"), policy.Limits{})
		}
	}
	for name, c := range map[string]struct {
		open func() (*pkcs8.PrivateKeyInfo, error)
		want []string
	}{
		"3DES of PKCS #12": {parse("p256.3des.der"), []string{"3DES-CBC", "PBKDF2", "SHA-1"}},
		"DEK-Info": {func() (*pkcs8.PrivateKeyInfo, error) {
			return pkcs8.ParsePEM(read(t, "p256.dek.pem"), []byte("secret"), policy.Limits{})
		}, []string{"MD5"}},
		"SHA-1 PRF":  {write(pkcs8.EncryptOptions{PRF: crypto.SHA1, Iterations: 10_000}), []string{"SHA-1"}},
		"1000 times": {write(pkcs8.EncryptOptions{Iterations: 1000}), []string{"PBKDF2"}},
		"current":    {write(pkcs8.EncryptOptions{}), nil},
	} {
		k, err := c.open()
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		// The DEK-Info fixture may use AES or triple DES.
		got := names(k.Warnings)
		if name == "DEK-Info" {
			got = slices.DeleteFunc(got, func(s string) bool { return s == "3DES-CBC" })
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: flagged %v, want %v", name, got, c.want)
		}
	}
}
