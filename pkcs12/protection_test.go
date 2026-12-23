package pkcs12

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"os"
	"slices"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/pbe"
)

// encryptedSafe returns a file whose one safe is encrypted and holds key in a
// plain key bag, which is protected by the safe alone (RFC 7292 4.2, 5.1).
func encryptedSafe(t *testing.T, key []byte, password []byte, nested bool) []byte {
	t.Helper()
	var bags der.Builder
	bag(&bags, oidKeyBag, Attributes{}, func(b *der.Builder) { b.Raw(key) })
	contents, err := safeContents(&bags)
	if err != nil {
		t.Fatal(err)
	}
	if nested {
		var outer der.Builder
		bag(&outer, oidSafeContentsBag, Attributes{}, func(b *der.Builder) { b.Raw(contents) })
		if contents, err = safeContents(&outer); err != nil {
			t.Fatal(err)
		}
	}
	alg, ct, err := pbe.Encrypt(pbe.Params{Iterations: 10_000}, password, contents)
	if err != nil {
		t.Fatal(err)
	}
	var as der.Builder
	as.Sequence(func(b *der.Builder) {
		b.Sequence(func(b *der.Builder) {
			b.OID(oidEncryptedData)
			b.Explicit(0, func(b *der.Builder) {
				b.Sequence(func(b *der.Builder) {
					b.Int64(0)
					b.Sequence(func(b *der.Builder) {
						b.OID(oidData)
						b.Raw(alg)
						b.Primitive(der.ClassContext, 0, ct)
					})
				})
			})
		})
	})
	authSafe, err := as.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	bmp, err := pbe.BMPString(password)
	if err != nil {
		t.Fatal(err)
	}
	// 2 is SHA-256.
	mac, err := macFor(MarshalOptions{MACHash: crypto.SHA256, MACIterations: 10_000}, 2, authSafe, password, bmp)
	if err != nil {
		t.Fatal(err)
	}
	var pfx der.Builder
	pfx.Sequence(func(b *der.Builder) { b.Int64(3); dataContent(authSafe)(b); b.Raw(mac) })
	out, err := pfx.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRewriteKeepsKeyProtected(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f, err := New(key, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	scalar := key.D.FillBytes(make([]byte, 32))
	for _, nested := range []bool{false, true} {
		parsed, err := Parse(encryptedSafe(t, f.Keys[0].Info.Raw, []byte("old"), nested), []byte("old"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(parsed.Keys) != 1 || parsed.Keys[0].Unshrouded {
			t.Fatalf("nested %v: a key protected by its safe is marked unshrouded", nested)
		}
		out, err := parsed.Marshal([]byte("new"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(out, scalar) {
			t.Fatalf("nested %v: the key was written in the clear", nested)
		}
	}
	// A key that did sit in the clear is still reported as such.
	f.Keys[0].Unshrouded = true
	out, err := f.Marshal([]byte("pw"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if parsed, err := Parse(out, []byte("pw"), nil); err != nil || !parsed.Keys[0].Unshrouded {
		t.Fatal("plain key bag in a plain safe:", err)
	}
}

// A local key identifier does not pair a key with another key's certificate.
func TestCertificateOfAnotherKey(t *testing.T) {
	certificate := func() (*ecdsa.PrivateKey, *x509.Certificate) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
		raw, err := x509.CreateCertificate(rand.Reader, template, template, &k.PublicKey, k)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(raw)
		if err != nil {
			t.Fatal(err)
		}
		return k, c
	}
	key, own := certificate()
	_, other := certificate()
	f, err := New(key, other, []*x509.Certificate{own})
	if err != nil {
		t.Fatal(err)
	}
	if c := f.CertificateFor(f.Keys[0]); c == nil || !bytes.Equal(c.Raw, own.Raw) {
		t.Error("the identifier won over the public key")
	}
	f.Certificates = f.Certificates[:1]
	if f.CertificateFor(f.Keys[0]) != nil {
		t.Error("another key's certificate returned")
	}
}

func TestProtectionWarnings(t *testing.T) {
	for name, want := range map[string][]string{
		"openssl-legacy.p12":  {"3DES-CBC", "PBKDF2", "RC2-CBC", "SHA-1"},
		"openssl-default.p12": {"PBKDF2"}, // 2048 iterations
	} {
		data, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := Parse(data, []byte("secret"), nil)
		if err != nil {
			t.Fatal(name, err)
		}
		var got []string
		for _, d := range f.Warnings {
			got = append(got, string(d.Algorithm))
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: flagged %v, want %v", name, got, want)
		}
	}
}
