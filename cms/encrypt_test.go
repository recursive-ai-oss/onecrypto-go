package cms_test

import (
	"bytes"
	"crypto/rand"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/policy"
)

type recipientCase struct {
	name string
	to   cms.Recipient
	key  cms.RecipientKey
	// openssl is the arguments with which the openssl command opens the
	// message, nil when it cannot.
	openssl []string
}

func recipientCases(t *testing.T) []recipientCase {
	var out []recipientCase
	dir := t.TempDir()
	for _, name := range []string{"rsa", "p256", "p384", "p521"} {
		key := recipientKey(t, name)
		certFile, keyFile := filepath.Join(dir, name+".pem"), filepath.Join(dir, name+".key.pem")
		for file, block := range map[string]*pem.Block{
			certFile: {Type: "CERTIFICATE", Bytes: key.Certificate.Raw},
			keyFile:  {Type: "PRIVATE KEY", Bytes: read(t, "encrypted/"+name+".key")},
		} {
			if err := os.WriteFile(file, pem.EncodeToMemory(block), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		args := []string{"-recip", certFile, "-inkey", keyFile}
		for _, ski := range []bool{false, true} {
			out = append(out, recipientCase{fmt.Sprint(name, " ski=", ski),
				cms.Recipient{Certificate: key.Certificate, SubjectKeyID: ski}, key, args})
		}
	}
	x := recipientKey(t, "x25519")
	c := x.Certificate
	for _, ski := range []bool{false, true} {
		out = append(out, recipientCase{fmt.Sprint("x25519 ski=", ski),
			cms.Recipient{Certificate: c, SubjectKeyID: ski}, x, nil})
	}
	id := []byte("key one")
	for _, n := range []int{16, 24, 32} {
		for _, padded := range []bool{false, true} {
			var args []string
			if !padded {
				args = []string{"-secretkey", hex.EncodeToString(testKEK[:n]), "-secretkeyid", hex.EncodeToString(id)}
			}
			out = append(out, recipientCase{fmt.Sprint("kek ", n, " padded=", padded),
				cms.Recipient{KEK: testKEK[:n], KeyID: id, PaddedKeyWrap: padded},
				cms.RecipientKey{KEK: testKEK[:n], KeyID: id}, args})
		}
	}
	return append(out, recipientCase{"password",
		cms.Recipient{Password: []byte("secret"), Iterations: 1000},
		cms.RecipientKey{Password: []byte("secret")}, []string{"-pwri_password", "secret"}})
}

// authEnvelopedDataOID is the DER of id-ct-authEnvelopedData,
// 1.2.840.113549.1.9.16.1.23, the content type at the start of such a message.
var authEnvelopedDataOID = []byte{6, 11, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 16, 1, 23}

func opensslDecrypts(t *testing.T, msg, want []byte, args []string) {
	t.Helper()
	if args == nil {
		return
	}
	major, minor := 1, 1
	// OpenSSL reads AuthEnvelopedData (RFC 5083), which carries AES-GCM, from
	// version 3.0.
	if bytes.Contains(msg[:min(len(msg), 24)], authEnvelopedDataOID) {
		major, minor = 3, 0
	}
	path := opensslNeeding(t, major, minor)
	if path == "" {
		return
	}
	dir := t.TempDir()
	in, out := filepath.Join(dir, "msg"), filepath.Join(dir, "out")
	if err := os.WriteFile(in, msg, 0o600); err != nil {
		t.Fatal(err)
	}
	args = append([]string{"cms", "-decrypt", "-binary", "-inform", "DER", "-in", in, "-out", out}, args...)
	if b, err := exec.Command(path, args...).CombinedOutput(); err != nil {
		t.Errorf("openssl: %v\n%s", err, b)
		return
	}
	if got, err := os.ReadFile(out); err != nil || !bytes.Equal(got, want) {
		t.Error("openssl read other content", err)
	}
}

var writtenCiphers = []policy.Algorithm{
	policy.AES128CBC, policy.AES192CBC, policy.AES256CBC, policy.AES128GCM, policy.AES192GCM, policy.AES256GCM,
}

// open decrypts a message every way and compares the content.
func open(t *testing.T, msg, want []byte, key cms.RecipientKey) *cms.DecryptResult {
	t.Helper()
	got, res, err := cms.DecryptBytes(msg, []cms.RecipientKey{key}, cbc)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("decrypt: %d bytes, %v", len(got), err)
	}
	var out bytes.Buffer
	o := &cms.DecryptOptions{AllowUnauthenticated: true, ReleaseUnverified: true}
	if _, err := cms.Decrypt(&out, bytes.NewReader(msg), []cms.RecipientKey{key}, o); err != nil || !bytes.Equal(out.Bytes(), want) {
		t.Fatalf("decrypt stream: %d bytes, %v", out.Len(), err)
	}
	return res
}

func TestEncryptRecipients(t *testing.T) {
	content := read(t, "encrypted/content.txt")
	for _, c := range recipientCases(t) {
		t.Run(c.name, func(t *testing.T) {
			for _, cipher := range writtenCiphers {
				o := &cms.EncryptOptions{Cipher: cipher}
				msg, err := cms.EncryptBytes(content, []cms.Recipient{c.to}, o)
				if err != nil {
					t.Fatal(cipher, err)
				}
				if _, err := (der.Options{DER: true}).Decode(msg); err != nil {
					t.Error("not DER:", err)
				}
				res := open(t, msg, content, c.key)
				if res.Cipher != cipher || res.Authenticated != (cipher[len(cipher)-3:] == "GCM") {
					t.Error(res.Cipher, res.Authenticated)
				}
				opensslDecrypts(t, msg, content, c.openssl)
			}
		})
	}
}

// Content around the sizes at which the streams cut it.
func TestEncryptStream(t *testing.T) {
	to := []cms.Recipient{{KEK: testKEK, KeyID: []byte("k")}}
	key := cms.RecipientKey{KEK: testKEK}
	for _, n := range []int{0, 1, 15, 16, 17, 64<<10 - 1, 64 << 10, 64<<10 + 1, 3<<16 - 16, 200_003} {
		content := make([]byte, n)
		rand.Read(content)
		for _, cipher := range []policy.Algorithm{policy.AES256CBC, policy.AES256GCM} {
			o := &cms.EncryptOptions{Cipher: cipher}
			var streamed bytes.Buffer
			if err := cms.Encrypt(&streamed, bytes.NewReader(content), to, o); err != nil {
				t.Fatal(n, err)
			}
			open(t, streamed.Bytes(), content, key)
			whole, err := cms.EncryptBytes(content, to, o)
			if err != nil {
				t.Fatal(n, err)
			}
			open(t, whole, content, key)
			if n == 200_003 {
				args := []string{"-secretkey", hex.EncodeToString(testKEK), "-secretkeyid", "6b"}
				opensslDecrypts(t, streamed.Bytes(), content, args)
				opensslDecrypts(t, whole, content, args)
			}
		}
	}
}

func TestEncryptAttributesAndSeveral(t *testing.T) {
	var cases []cms.Recipient
	var keys []cms.RecipientKey
	for _, c := range recipientCases(t) {
		cases, keys = append(cases, c.to), append(keys, c.key)
	}
	cases = append(cases, cms.Recipient{Password: []byte("another"), Iterations: 1000})
	keys = append(keys, cms.RecipientKey{Password: []byte("another")})
	note := cms.Attribute{Type: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}, Values: [][]byte{{0x0c, 1, 'x'}}}
	o := &cms.EncryptOptions{
		ContentType: cms.OIDTSTInfo, AuthAttributes: []cms.Attribute{note}, UnprotectedAttributes: []cms.Attribute{note},
	}
	msg, err := cms.EncryptBytes([]byte("content"), cases, o)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range keys {
		res := open(t, msg, []byte("content"), key)
		if !res.ContentType.Equal(cms.OIDTSTInfo) || len(res.AuthAttributes) != 2 || len(res.UnprotectedAttributes) != 1 {
			t.Error(res.ContentType, res.AuthAttributes, res.UnprotectedAttributes)
		}
	}
	parsed, err := cms.ParseAuthEnvelopedData(msg, policy.Limits{})
	if err != nil || len(parsed.Recipients) != len(cases) {
		t.Fatal(err)
	}
}

// Nothing is used again for a second message or a second recipient.
func TestEncryptIsFresh(t *testing.T) {
	var to []cms.Recipient
	for _, c := range recipientCases(t) {
		to = append(to, c.to, c.to)
	}
	seen := map[string]bool{}
	for range 2 {
		msg, err := cms.EncryptBytes(make([]byte, 32), to, nil)
		if err != nil {
			t.Fatal(err)
		}
		a, err := cms.ParseAuthEnvelopedData(msg, policy.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		values := [][]byte{a.ContentEncryptionAlgorithm.Parameters, a.EncryptedContent, a.MAC}
		for _, r := range a.Recipients {
			// The key wrap under a KEK is deterministic, and the content key
			// differs between messages only.
			if r.Type != cms.RecipientKEK {
				values = append(values, r.Raw)
			}
		}
		for _, v := range values {
			if seen[string(v)] {
				t.Fatalf("repeated: %x", v)
			}
			seen[string(v)] = true
		}
	}
}

func TestEncryptRefuses(t *testing.T) {
	rsa := recipientKey(t, "rsa").Certificate
	kek := cms.Recipient{KEK: testKEK, KeyID: []byte("k")}
	note := cms.Attribute{Type: cms.OIDAttributeMessageDigest, Values: [][]byte{{4, 0}}}
	noSigning := cert(t, "openssl/p256.cer") // digitalSignature only
	for name, c := range map[string]struct {
		to   []cms.Recipient
		o    cms.EncryptOptions
		want error
	}{
		"no recipients":      {nil, cms.EncryptOptions{}, onecrypto.ErrFormat},
		"empty recipient":    {[]cms.Recipient{{}}, cms.EncryptOptions{}, onecrypto.ErrFormat},
		"two kinds":          {[]cms.Recipient{{Certificate: rsa, KEK: testKEK}}, cms.EncryptOptions{}, onecrypto.ErrFormat},
		"KEK length":         {[]cms.Recipient{{KEK: testKEK[:20], KeyID: []byte("k")}}, cms.EncryptOptions{}, onecrypto.ErrFormat},
		"no KeyID":           {[]cms.Recipient{{KEK: testKEK}}, cms.EncryptOptions{}, onecrypto.ErrFormat},
		"3DES":               {[]cms.Recipient{kek}, cms.EncryptOptions{Cipher: policy.TripleDESCBC}, onecrypto.ErrPolicy},
		"ChaCha20":           {[]cms.Recipient{kek}, cms.EncryptOptions{Cipher: policy.ChaCha20Poly1305}, onecrypto.ErrUnsupported},
		"CBC, strict":        {[]cms.Recipient{kek}, cms.EncryptOptions{Cipher: policy.AES256CBC, Policy: policy.Strict()}, onecrypto.ErrPolicy},
		"v1.5 under strict":  {[]cms.Recipient{{Certificate: rsa, PKCS1v15: true}}, cms.EncryptOptions{Policy: policy.Strict()}, onecrypto.ErrPolicy},
		"v1.5 with OAEPHash": {[]cms.Recipient{{Certificate: rsa, PKCS1v15: true, OAEPHash: 5}}, cms.EncryptOptions{}, onecrypto.ErrFormat},
		"SHA-1 OAEP":         {[]cms.Recipient{{Certificate: rsa, OAEPHash: 3}}, cms.EncryptOptions{Policy: policy.Strict()}, onecrypto.ErrPolicy},
		"key usage":          {[]cms.Recipient{{Certificate: noSigning}}, cms.EncryptOptions{}, onecrypto.ErrPolicy},
		"few iterations":     {[]cms.Recipient{{Password: []byte("p"), Iterations: 10}}, cms.EncryptOptions{}, onecrypto.ErrPolicy},
		"auth attributes":    {[]cms.Recipient{kek}, cms.EncryptOptions{Cipher: policy.AES256CBC, AuthAttributes: []cms.Attribute{note}}, onecrypto.ErrFormat},
		"reserved":           {[]cms.Recipient{kek}, cms.EncryptOptions{AuthAttributes: []cms.Attribute{note}}, onecrypto.ErrFormat},
	} {
		var out bytes.Buffer
		if err := cms.Encrypt(&out, bytes.NewReader([]byte("x")), c.to, &c.o); !errors.Is(err, c.want) || out.Len() != 0 {
			t.Error(name, err, out.Len())
		}
		if _, err := cms.EncryptBytes([]byte("x"), c.to, &c.o); !errors.Is(err, c.want) {
			t.Error(name, "bytes:", err)
		}
	}
}

func ExampleEncryptBytes() {
	kek := make([]byte, 32) // a key both sides hold
	if _, err := rand.Read(kek); err != nil {
		panic(err)
	}
	msg, err := cms.EncryptBytes([]byte("Hello"), []cms.Recipient{{KEK: kek, KeyID: []byte("2026")}}, nil)
	if err != nil {
		panic(err)
	}
	content, res, err := cms.DecryptBytes(msg, []cms.RecipientKey{{KEK: kek}}, nil)
	fmt.Println(string(content), res.Cipher, res.Authenticated, err)
	// Output: Hello AES-256-GCM true <nil>
}

func ExampleDecrypt() {
	password := []byte("correct horse battery staple")
	var msg bytes.Buffer
	to := []cms.Recipient{{Password: password}}
	if err := cms.Encrypt(&msg, bytes.NewReader([]byte("Hello")), to, nil); err != nil {
		panic(err)
	}
	var content bytes.Buffer
	if _, err := cms.Decrypt(&content, &msg, []cms.RecipientKey{{Password: password}}, nil); err != nil {
		// Discard what was written to content.
		panic(err)
	}
	io.Copy(os.Stdout, &content)
	// Output: Hello
}
