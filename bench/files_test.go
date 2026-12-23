package bench

import (
	"bytes"
	"io"
	"testing"

	fage "filippo.io/age"
	gominisign "github.com/jedisct1/go-minisign"

	"recursiveai.org/go/onecrypto/age"
	"recursiveai.org/go/onecrypto/minisign"
)

var fileSizes = []int{4 << 10, 16 << 20}

type ageLib struct {
	name             string
	encrypt, decrypt func([]byte) ([]byte, error)
}

func ageLibs() []ageLib {
	theirs := must(fage.GenerateX25519Identity())
	identity := must(age.ParseIdentity(theirs.String()))
	recipient := must(age.ParseRecipient(theirs.Recipient().String()))
	return []ageLib{
		{
			ours,
			func(p []byte) ([]byte, error) { return age.EncryptBytes(p, []age.Recipient{recipient}, nil) },
			func(c []byte) ([]byte, error) { return age.DecryptBytes(c, identity) },
		},
		{
			"filippo",
			func(p []byte) ([]byte, error) {
				var out bytes.Buffer
				w, err := fage.Encrypt(&out, theirs.Recipient())
				if err != nil {
					return nil, err
				}
				if _, err := w.Write(p); err != nil {
					return nil, err
				}
				err = w.Close()
				return out.Bytes(), err
			},
			func(c []byte) ([]byte, error) {
				r, err := fage.Decrypt(bytes.NewReader(c), theirs)
				if err != nil {
					return nil, err
				}
				return io.ReadAll(r)
			},
		},
	}
}

func TestAge(t *testing.T) {
	plain := data(200<<10 + 1)
	libs := ageLibs()
	for _, w := range libs {
		file, err := w.encrypt(plain)
		ok(t, w.name+" encrypt", err)
		for _, r := range libs {
			got, err := r.decrypt(file)
			ok(t, r.name+" decrypts "+w.name, err)
			same(t, r.name, got, plain)
		}
	}
}

func BenchmarkAge(b *testing.B) {
	libs := ageLibs()
	for _, n := range fileSizes {
		plain := data(n)
		file := must(libs[0].encrypt(plain))
		var encrypt, decrypt []side
		for _, l := range libs {
			encrypt = append(encrypt, side{l.name, func() error { _, err := l.encrypt(plain); return err }})
			decrypt = append(decrypt, side{l.name, func() error { _, err := l.decrypt(file); return err }})
		}
		versus(b, "encrypt-"+sizeName(n), n, encrypt...)
		versus(b, "decrypt-"+sizeName(n), n, decrypt...)
	}
}

type minisignLib struct {
	name   string
	sign   func([]byte) ([]byte, error)
	verify func(message, signature []byte) error
}

// Both sign the BLAKE2b hash of the message, with one key. go-minisign takes the
// message as a slice, so ours reads the same slice through a bytes.Reader.
func minisignLibs() []minisignLib {
	key := must(minisign.GenerateKey())
	secret := must(key.Marshal(nil))
	theirKey := must(gominisign.DecodePrivateKey(string(secret)))
	public := key.Public()
	theirPublic := must(gominisign.DecodePublicKey(string(public.Marshal())))
	return []minisignLib{
		{
			ours,
			func(m []byte) ([]byte, error) { return minisign.Sign(bytes.NewReader(m), key, nil) },
			func(m, s []byte) error {
				_, err := minisign.Verify(bytes.NewReader(m), s, public, nil)
				return err
			},
		},
		{
			"gominisign",
			func(m []byte) ([]byte, error) {
				sig, err := theirKey.Sign(m, gominisign.SignOptions{Hashed: true})
				if err != nil {
					return nil, err
				}
				return sig.Encode(), nil
			},
			func(m, s []byte) error {
				sig, err := gominisign.DecodeSignature(string(s))
				if err != nil {
					return err
				}
				valid, err := theirPublic.Verify(m, sig)
				if err != nil {
					return err
				}
				return accepted(valid)
			},
		},
	}
}

func TestMinisign(t *testing.T) {
	message := data(200 << 10)
	libs := minisignLibs()
	for _, w := range libs {
		sig, err := w.sign(message)
		ok(t, w.name+" sign", err)
		for _, r := range libs {
			ok(t, r.name+" verifies "+w.name, r.verify(message, sig))
		}
	}
}

func BenchmarkMinisign(b *testing.B) {
	libs := minisignLibs()
	for _, n := range fileSizes {
		message := data(n)
		signature := must(libs[0].sign(message))
		var sign, verify []side
		for _, l := range libs {
			sign = append(sign, side{l.name, func() error { _, err := l.sign(message); return err }})
			verify = append(verify, side{l.name, func() error { return l.verify(message, signature) }})
		}
		versus(b, "sign-"+sizeName(n), n, sign...)
		versus(b, "verify-"+sizeName(n), n, verify...)
	}
}
