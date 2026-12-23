package hwkeys

import (
	"bytes"
	"crypto/ecdh"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// What a token holds is parsed without a panic, and only real keys come out.
func FuzzTokenPublicKey(f *testing.F) {
	key, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	params, _ := asn1.Marshal(nistCurves[0].oid)
	raw := key.PublicKey().Bytes()
	wrapped, _ := asn1.Marshal(raw)
	for _, value := range [][]byte{raw, wrapped, raw[1:], nil} {
		f.Add(params, value, []byte{1, 0, 1})
	}
	ed, _ := asn1.MarshalWithParams("edwards25519", "printable")
	f.Add(ed, make([]byte, 32), []byte{3})
	f.Fuzz(func(t *testing.T, params, value, exponent []byte) {
		rsaPublic(value, exponent)
		ecPublic(KeyEdwards, params, value)
		if pub := ecPublic(KeyEC, params, value); pub != nil && len(value) == 0 {
			t.Fatal("a key out of nothing")
		}
	})
}

func TestTokenPoint(t *testing.T) {
	key, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	params, _ := asn1.Marshal(nistCurves[0].oid)
	raw := key.PublicKey().Bytes()
	wrapped, _ := asn1.Marshal(raw)
	for _, value := range [][]byte{raw, wrapped} {
		if ecPublic(KeyEC, params, value) == nil {
			t.Errorf("a point of %d octets is refused", len(value))
		}
	}
	off := bytes.Clone(raw)
	off[64] ^= 1
	other, _ := asn1.Marshal(nistCurves[1].oid)
	for _, c := range [][2][]byte{{params, off}, {params, raw[:64]}, {params, append(wrapped, 0)}, {other, raw}, {nil, raw}} {
		if ecPublic(KeyEC, c[0], c[1]) != nil {
			t.Errorf("accepted %x %x", c[0], c[1])
		}
	}
	if fieldSize(elliptic.P521()) != 66 {
		t.Error("P-521 size")
	}
}

// RFC 8017 7.2.2: 00 02, at least eight non-zero octets, 00, the message.
func TestPadding(t *testing.T) {
	block := func(first, second byte, ps int, message string) []byte {
		em := append([]byte{first, second}, bytes.Repeat([]byte{9}, ps)...)
		return append(append(em, 0), message...)
	}
	standIn := []byte("ssss")
	for _, c := range []struct {
		em    []byte
		valid bool
	}{
		{block(0, 2, 8, "abcd"), true},
		{block(0, 2, 7, "abcd"), false},
		{block(0, 1, 8, "abcd"), false},
		{block(1, 2, 8, "abcd"), false},
		{append([]byte{0, 2}, bytes.Repeat([]byte{9}, 20)...), false},
	} {
		message, valid := unpad(c.em)
		if (valid == 1) != c.valid || c.valid && string(message) != "abcd" {
			t.Errorf("unpad(%x) = %q, %d", c.em, message, valid)
		}
		want := standIn
		if c.valid {
			want = []byte("abcd")
		}
		if got := unpadSessionKey(c.em, standIn); !bytes.Equal(got, want) {
			t.Errorf("unpadSessionKey(%x) = %q", c.em, got)
		}
	}
	// A good block with a message of another length.
	if got := unpadSessionKey(block(0, 2, 8, "abcde"), standIn); !bytes.Equal(got, standIn) {
		t.Errorf("wrong length: %q", got)
	}
}

func TestStandInSecretStaysHidden(t *testing.T) {
	secret := []byte("SECRETSECRETSECRET")
	for _, o := range []any{OSKeyOptions{StandInSecret: secret}, &OSKeyOptions{StandInSecret: secret},
		SessionOptions{StandInSecret: secret}, &SessionOptions{StandInSecret: secret}} {
		encoded, err := json.Marshal(o)
		if err != nil {
			t.Fatal(err)
		}
		printed := fmt.Sprintf("%v %+v %#v %s", o, o, o, encoded)
		// As text, as numbers and in base64.
		for _, form := range []string{"SECRET", "83 69 67", "0x53, 0x45", base64.StdEncoding.EncodeToString(secret)} {
			if strings.Contains(printed, form) {
				t.Errorf("%T shows the secret: %s", o, printed)
			}
		}
	}
}
