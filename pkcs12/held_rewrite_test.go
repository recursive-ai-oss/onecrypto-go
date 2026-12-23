package pkcs12

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/pbe"
)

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
