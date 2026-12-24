package cms_test

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/policy"
)

// The key-encryption keys of testdata/encrypted are prefixes of this.
var testKEK = []byte{
	0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
	16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
}

var testKEKID = []byte{0xc0, 0xc1, 0xc2, 0xc3, 0xc4}

func recipientKey(t testing.TB, name string) cms.RecipientKey {
	t.Helper()
	key, err := x509.ParsePKCS8PrivateKey(read(t, "encrypted/"+name+".key"))
	if err != nil {
		t.Fatal(err)
	}
	return cms.RecipientKey{Certificate: cert(t, "encrypted/"+name+".cer"), Key: key}
}

// keysFor returns the keys that open a message of testdata/encrypted, one per
// recipient kind it has.
func keysFor(t testing.TB, name string) []cms.RecipientKey {
	switch {
	case strings.HasPrefix(name, "rsa-"), strings.HasPrefix(name, "legacy-"), name == "indefinite":
		return []cms.RecipientKey{recipientKey(t, "rsa")}
	case name == "indefinite-gcm":
		return []cms.RecipientKey{recipientKey(t, "p384")}
	case name == "ecdh-keyid", name == "ecdh-des3":
		return []cms.RecipientKey{recipientKey(t, "p256")}
	case strings.HasPrefix(name, "ecdh-"):
		return []cms.RecipientKey{recipientKey(t, strings.Split(name, "-")[1])}
	case strings.HasPrefix(name, "kek-"):
		n := map[string]int{"128": 16, "192": 24, "256": 32}[strings.Split(name, "-")[1]]
		return []cms.RecipientKey{{KEK: testKEK[:n], KeyID: testKEKID}}
	case strings.HasPrefix(name, "password-"):
		return []cms.RecipientKey{{Password: []byte("secret")}}
	case name == "several":
		return []cms.RecipientKey{recipientKey(t, "rsa"), recipientKey(t, "p256"), {KEK: testKEK}}
	}
	t.Fatal("no key for", name)
	return nil
}

func encryptedMessages(t testing.TB) []string {
	files, err := filepath.Glob("testdata/encrypted/*.der")
	if err != nil || len(files) < 40 {
		t.Fatal("test data missing", err)
	}
	var names []string
	for _, f := range files {
		names = append(names, strings.TrimSuffix(filepath.Base(f), ".der"))
	}
	return names
}

// cbc reads content that carries no authentication tag.
var cbc = &cms.DecryptOptions{AllowUnauthenticated: true}

var legacyOptions = &cms.DecryptOptions{AllowLegacyCiphers: true, AllowUnauthenticated: true}

func TestDecryptOpenSSL(t *testing.T) {
	want := read(t, "encrypted/content.txt")
	for _, name := range encryptedMessages(t) {
		msg := read(t, "encrypted/"+name+".der")
		for i, key := range keysFor(t, name) {
			keys := []cms.RecipientKey{key}
			got, _, err := cms.DecryptBytes(msg, keys, legacyOptions)
			if err != nil || !bytes.Equal(got, want) {
				t.Errorf("%s key %d: %q, %v", name, i, got, err)
				continue
			}
			var out bytes.Buffer
			if _, err := cms.Decrypt(&out, bytes.NewReader(msg), keys, legacyOptions); err != nil || !bytes.Equal(out.Bytes(), want) {
				t.Errorf("%s key %d, stream: %v", name, i, err)
			}
			out.Reset()
			o := &cms.DecryptOptions{AllowLegacyCiphers: true, AllowUnauthenticated: true, ReleaseUnverified: true}
			if _, err := cms.Decrypt(&out, bytes.NewReader(msg), keys, o); err != nil || !bytes.Equal(out.Bytes(), want) {
				t.Errorf("%s key %d, unverified stream: %v", name, i, err)
			}
		}
		legacy := strings.HasPrefix(name, "legacy-") || name == "ecdh-des3"
		if _, _, err := cms.DecryptBytes(msg, keysFor(t, name), cbc); legacy != errors.Is(err, onecrypto.ErrPolicy) {
			t.Error(name, "without AllowLegacyCiphers:", err)
		}
	}
}

// wrongKeys returns keys that match the recipients of a message and do not
// open it.
func wrongKeys(t testing.TB, keys []cms.RecipientKey) []cms.RecipientKey {
	k := keys[0]
	switch {
	case k.KEK != nil:
		k.KEK = bytes.Clone(k.KEK)
		k.KEK[3] ^= 1
	case k.Password != nil:
		k.Password = []byte("Secret")
	default:
		if _, ok := k.Key.(*rsa.PrivateKey); ok {
			other, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				t.Fatal(err)
			}
			k.Key = other
		} else {
			// The key of another curve under this certificate.
			other := recipientKey(t, "p256")
			if bytes.Equal(other.Certificate.Raw, k.Certificate.Raw) {
				other = recipientKey(t, "p384")
			}
			k.Key = other.Key
		}
	}
	return []cms.RecipientKey{k}
}

func TestDecryptRefusals(t *testing.T) {
	for _, name := range []string{
		"rsa-v15-aes-256-gcm", "rsa-oaep-sha256", "ecdh-p256-gcm", "ecdh-p384-sha256",
		"kek-256-cbc", "kek-128-gcm", "password-cbc",
	} {
		msg := read(t, "encrypted/"+name+".der")
		keys := keysFor(t, name)
		t.Run(name, func(t *testing.T) {
			got, res, err := cms.DecryptBytes(msg, wrongKeys(t, keys), cbc)
			// CBC padding can be right by chance, but not after a failed
			// unwrap.
			if got != nil || res != nil || err != onecrypto.ErrDecryption {
				t.Error("wrong key:", err)
			}
			for n := range len(msg) {
				if _, _, err := cms.DecryptBytes(msg[:n], keys, cbc); !errors.Is(err, onecrypto.ErrFormat) {
					t.Fatalf("%d of %d bytes: %v", n, len(msg), err)
				}
			}
			if _, _, err := cms.DecryptBytes(append(bytes.Clone(msg), 0), keys, cbc); !errors.Is(err, onecrypto.ErrFormat) {
				t.Error("trailing data:", err)
			}
			plain := read(t, "encrypted/content.txt")
			authenticated := strings.HasSuffix(name, "gcm") || name == "rsa-oaep-sha256"
			// One bit of every octet, a different one each time.
			for i := 0; i < len(msg)*8; i += 9 {
				damaged := bytes.Clone(msg)
				damaged[i/8] ^= 1 << (i % 8)
				got, _, err := cms.DecryptBytes(damaged, keys, cbc)
				if err != nil && got != nil {
					t.Fatalf("bit %d: content with an error", i)
				}
				if err == nil && authenticated && !bytes.Equal(got, plain) {
					t.Fatalf("bit %d: altered content accepted", i)
				}
				if !authenticated {
					continue
				}
				var out bytes.Buffer
				if _, err := cms.Decrypt(&out, bytes.NewReader(damaged), keys, cbc); err != nil && out.Len() != 0 {
					t.Fatalf("bit %d: released %d bytes before %v", i, out.Len(), err)
				}
			}
		})
	}
}

// failingDecrypter reports a Decrypter that fails, as hardware does.
type failingDecrypter struct{ *rsa.PrivateKey }

func (failingDecrypter) Decrypt(io.Reader, []byte, crypto.DecrypterOpts) ([]byte, error) {
	return nil, errors.New("token: padding check failed")
}

func TestDecrypterErrorsAreHidden(t *testing.T) {
	for _, name := range []string{"rsa-v15-aes-256-gcm", "rsa-oaep-sha256", "rsa-v15-aes-256-cbc"} {
		key := recipientKey(t, "rsa")
		key.Key = failingDecrypter{key.Key.(*rsa.PrivateKey)}
		_, _, err := cms.DecryptBytes(read(t, "encrypted/"+name+".der"), []cms.RecipientKey{key}, cbc)
		// The CBC message goes on with a random key, so it may, rarely, unpad.
		if err != onecrypto.ErrDecryption && !strings.HasSuffix(name, "cbc") {
			t.Error(name, err)
		}
	}
}

func TestDecryptOptions(t *testing.T) {
	v15 := read(t, "encrypted/rsa-v15-aes-256-cbc.der")
	rsaKey := []cms.RecipientKey{recipientKey(t, "rsa")}
	check := func(name string, msg []byte, keys []cms.RecipientKey, o cms.DecryptOptions, want error) {
		t.Helper()
		o.AllowUnauthenticated = name != "CBC refused"
		var out bytes.Buffer
		_, err := cms.Decrypt(&out, bytes.NewReader(msg), keys, &o)
		if !errors.Is(err, want) || out.Len() != 0 {
			t.Error(name, err, out.Len())
		}
		if _, _, err := cms.DecryptBytes(msg, keys, &o); !errors.Is(err, want) {
			t.Error(name, "bytes:", err)
		}
	}
	check("v1.5 refused", v15, rsaKey, cms.DecryptOptions{RefusePKCS1v15: true}, onecrypto.ErrPolicy)
	check("CBC refused", v15, rsaKey, cms.DecryptOptions{}, onecrypto.ErrPolicy)
	check("strict", v15, rsaKey, cms.DecryptOptions{Policy: policy.Strict()}, onecrypto.ErrPolicy)
	check("no keys", v15, nil, cms.DecryptOptions{}, onecrypto.ErrWrongKey)
	check("another kind of key", v15, []cms.RecipientKey{{Password: []byte("x")}}, cms.DecryptOptions{}, onecrypto.ErrWrongKey)
	check("another recipient", v15, []cms.RecipientKey{recipientKey(t, "p256")}, cms.DecryptOptions{}, onecrypto.ErrWrongKey)

	limited := func(set func(*policy.Limits)) cms.DecryptOptions {
		p := policy.Standard()
		set(&p.Limits)
		return cms.DecryptOptions{Policy: p}
	}
	several := read(t, "encrypted/several.der")
	check("recipients", several, rsaKey, limited(func(l *policy.Limits) { l.MaxRecipients = 2 }), onecrypto.ErrLimit)
	check("iterations", read(t, "encrypted/password-cbc.der"), []cms.RecipientKey{{Password: []byte("secret")}},
		limited(func(l *policy.Limits) { l.MaxPBKDF2Iterations = 100 }), onecrypto.ErrLimit)
	check("overhead", several, rsaKey, limited(func(l *policy.Limits) { l.MaxMessageOverhead = 100 }), onecrypto.ErrLimit)
	check("GCM content", read(t, "encrypted/rsa-oaep-sha256.der"), rsaKey, limited(func(l *policy.Limits) { l.MaxContentSize = 16 }), onecrypto.ErrLimit)
	o := limited(func(l *policy.Limits) { l.MaxContentSize = 16 })
	o.AllowUnauthenticated = true
	if _, _, err := cms.DecryptBytes(v15, rsaKey, &o); !errors.Is(err, onecrypto.ErrLimit) {
		t.Error("CBC content:", err)
	}
}

func TestParseEnvelopes(t *testing.T) {
	e, err := cms.ParseEnvelopedData(read(t, "encrypted/indefinite.der"), policy.Limits{})
	if err != nil || len(e.Recipients) != 1 || e.Recipients[0].Type != cms.RecipientKeyTransport || len(e.EncryptedContent) == 0 {
		t.Fatal(e, err)
	}
	a, err := cms.ParseAuthEnvelopedData(read(t, "encrypted/several.der"), policy.Limits{})
	if err != nil || len(a.Recipients) != 3 || len(a.MAC) != 16 {
		t.Fatal(a, err)
	}
	if _, err := cms.ParseAuthEnvelopedData(read(t, "encrypted/indefinite.der"), policy.Limits{}); !errors.Is(err, onecrypto.ErrFormat) {
		t.Error("wrong type:", err)
	}
}

func FuzzParseEnveloped(f *testing.F) {
	seeds, _ := filepath.Glob("testdata/encrypted/*.der")
	pq, _ := filepath.Glob("testdata/pq/*-cms.der")
	seeds = append(seeds, pq...)
	for _, s := range seeds {
		data, err := os.ReadFile(s)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	limits := policy.Limits{MaxContentSize: 1 << 20, MaxMessageOverhead: 1 << 20, MaxElements: 4096}
	f.Fuzz(func(t *testing.T, data []byte) {
		if e, err := cms.ParseEnvelopedData(data, limits); err == nil && len(e.Recipients) == 0 {
			t.Fatal("no recipients")
		}
		if a, err := cms.ParseAuthEnvelopedData(data, limits); err == nil && len(a.Recipients) == 0 {
			t.Fatal("no recipients")
		}
	})
}

// The keys of the seeds drive decryption past the parser. Password derivation
// is kept cheap.
func FuzzDecrypt(f *testing.F) {
	seeds, _ := filepath.Glob("testdata/encrypted/*.der")
	pq, _ := filepath.Glob("testdata/pq/*-cms.der")
	seeds = append(seeds, pq...)
	for _, s := range seeds {
		data, err := os.ReadFile(s)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	keys := []cms.RecipientKey{recipientKey(f, "rsa"), recipientKey(f, "p256"), {KEK: testKEK}, {Password: []byte("secret")}}
	p := policy.Standard()
	p.Limits = policy.Limits{MaxContentSize: 1 << 20, MaxMessageOverhead: 1 << 20, MaxElements: 4096, MaxPBKDF2Iterations: 4096}
	o := &cms.DecryptOptions{AllowUnauthenticated: true, Policy: p, AllowLegacyCiphers: true}
	alone := []cms.RecipientKey{{Key: keys[0].Key}}
	every := *o
	every.TryEveryPKCS1v15Recipient = true
	f.Fuzz(func(t *testing.T, data []byte) {
		got, _, err := cms.DecryptBytes(data, keys, o)
		if err != nil && got != nil {
			t.Fatal("content with an error")
		}
		// The same message with an RSA key and no certificate, every
		// recipient tried.
		if got, _, err := cms.DecryptBytes(data, alone, &every); err != nil && got != nil {
			t.Fatal("content with an error")
		}
	})
}
