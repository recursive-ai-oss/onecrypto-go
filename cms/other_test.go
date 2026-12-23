package cms_test

import (
	"bytes"
	"compress/zlib"
	"crypto"
	"encoding/asn1"
	"encoding/hex"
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

// opensslCMS runs "openssl cms" on a message and returns what it writes, or
// nil without an OpenSSL command that can.
func opensslCMS(t *testing.T, msg []byte, args ...string) []byte {
	t.Helper()
	path := opensslNeeding(t, 1, 1)
	if path == "" {
		return nil
	}
	dir := t.TempDir()
	in, out := filepath.Join(dir, "in"), filepath.Join(dir, "out")
	if err := os.WriteFile(in, msg, 0o600); err != nil {
		t.Fatal(err)
	}
	args = append([]string{"cms", "-binary", "-out", out}, args...)
	if b, err := exec.Command(path, append(args, "-in", in)...).CombinedOutput(); err != nil {
		t.Errorf("openssl %v: %v\n%s", args, err, b)
		return nil
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// damage calls refused for every truncation of msg and checked for one
// damaged bit in every octet.
func damage(t *testing.T, msg []byte, read func([]byte) ([]byte, error), want []byte) {
	t.Helper()
	for n := range len(msg) {
		if _, err := read(msg[:n]); err == nil {
			t.Fatalf("%d of %d bytes accepted", n, len(msg))
		}
	}
	if _, err := read(append(bytes.Clone(msg), 0)); !errors.Is(err, onecrypto.ErrFormat) {
		t.Error("trailing data:", err)
	}
	for i := 0; i < len(msg)*8; i += 9 {
		damaged := bytes.Clone(msg)
		damaged[i/8] ^= 1 << (i % 8)
		if got, err := read(damaged); err == nil && want != nil && !bytes.Equal(got, want) {
			t.Fatalf("bit %d: altered content accepted", i)
		}
	}
}

func sample(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte(i*7 + i>>8)
	}
	return out
}

func TestCompressedData(t *testing.T) {
	read := func(msg []byte) ([]byte, error) {
		var out bytes.Buffer
		_, err := cms.Decompress(&out, bytes.NewReader(msg), nil)
		return out.Bytes(), err
	}
	for _, n := range []int{0, 100, 200_000} {
		content := sample(n)
		var streamed bytes.Buffer
		if err := cms.Compress(&streamed, bytes.NewReader(content), nil); err != nil {
			t.Fatal(err)
		}
		whole, err := cms.CompressBytes(content, &cms.CompressOptions{ContentType: cms.OIDTSTInfo})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := (der.Options{DER: true}).Decode(whole); err != nil {
			t.Error("not DER:", err)
		}
		for _, msg := range [][]byte{streamed.Bytes(), whole} {
			if got, err := read(msg); err != nil || !bytes.Equal(got, content) {
				t.Fatal(n, err)
			}
		}
		if n == 100 {
			// The checksum inside guards the content.
			damage(t, whole, read, content)
		}
	}
	bomb, err := cms.CompressBytes(make([]byte, 1<<20), nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, set := range map[string]func(*policy.Limits){
		"size":  func(l *policy.Limits) { l.MaxDecompressedSize = 1 << 16 },
		"ratio": func(l *policy.Limits) { l.MaxDecompressionRatio = 100 },
	} {
		p := policy.Standard()
		set(&p.Limits)
		if _, err := cms.Decompress(io.Discard, bytes.NewReader(bomb), &cms.DecompressOptions{Policy: p}); !errors.Is(err, onecrypto.ErrLimit) {
			t.Error(name, err)
		}
	}
	// Octets after the zlib stream are not ignored.
	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	w.Close()
	z.WriteByte(0)
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.OID(cms.OIDCompressedData)
		b.Explicit(0, func(b *der.Builder) {
			b.Sequence(func(b *der.Builder) {
				b.Int64(0)
				b.Sequence(func(b *der.Builder) { b.OID(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 3, 8}) })
				b.Sequence(func(b *der.Builder) {
					b.OID(cms.OIDData)
					b.Explicit(0, func(b *der.Builder) { b.OctetString(z.Bytes()) })
				})
			})
		})
	})
	msg, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := read(msg); !errors.Is(err, onecrypto.ErrFormat) {
		t.Error("data after the stream:", err)
	}
}

func TestDigestedData(t *testing.T) {
	content := sample(1000)
	read := func(msg []byte) ([]byte, error) {
		var out bytes.Buffer
		_, err := cms.VerifyDigest(&out, bytes.NewReader(msg), nil)
		return out.Bytes(), err
	}
	for _, h := range []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512} {
		o := &cms.DigestOptions{Hash: h}
		var streamed bytes.Buffer
		if err := cms.Digest(&streamed, bytes.NewReader(content), o); err != nil {
			t.Fatal(err)
		}
		whole, err := cms.DigestBytes(content, o)
		if err != nil {
			t.Fatal(err)
		}
		for _, msg := range [][]byte{streamed.Bytes(), whole} {
			if got, err := read(msg); err != nil || !bytes.Equal(got, content) {
				t.Fatal(h, err)
			}
		}
		if got := opensslCMS(t, whole, "-digest_verify", "-inform", "DER"); got != nil && !bytes.Equal(got, content) {
			t.Error("openssl read other content")
		}
		damage(t, whole, read, content)
		o.Detached = true
		detached, err := cms.DigestBytes(content, o)
		if err != nil {
			t.Fatal(err)
		}
		if res, err := cms.VerifyDigestDetached(bytes.NewReader(detached), bytes.NewReader(content), nil); err != nil || res.Hash != h {
			t.Error("detached:", err)
		}
		if _, err := cms.VerifyDigestDetached(bytes.NewReader(detached), bytes.NewReader(content[1:]), nil); !errors.Is(err, onecrypto.ErrTampered) {
			t.Error("other content:", err)
		}
		if _, err := read(detached); !errors.Is(err, onecrypto.ErrFormat) {
			t.Error("detached without content:", err)
		}
	}
	if _, err := cms.DigestBytes(nil, &cms.DigestOptions{Hash: crypto.SHA1}); !errors.Is(err, onecrypto.ErrPolicy) {
		t.Error("SHA-1:", err)
	}
}

func TestAuthenticatedData(t *testing.T) {
	content := sample(1000)
	var to []cms.Recipient
	var keys []cms.RecipientKey
	for _, c := range recipientCases(t) {
		to, keys = append(to, c.to), append(keys, c.key)
	}
	for _, h := range []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512} {
		for _, bare := range []bool{false, true} {
			o := &cms.AuthenticateOptions{MAC: h, NoAuthAttributes: bare}
			var streamed bytes.Buffer
			if err := cms.Authenticate(&streamed, bytes.NewReader(content), to, o); err != nil {
				t.Fatal(err)
			}
			whole, err := cms.AuthenticateBytes(content, to, o)
			if err != nil {
				t.Fatal(err)
			}
			for _, msg := range [][]byte{streamed.Bytes(), whole} {
				for _, key := range keys {
					var out bytes.Buffer
					res, err := cms.VerifyAuthenticated(&out, bytes.NewReader(msg), []cms.RecipientKey{key}, nil)
					if err != nil || !bytes.Equal(out.Bytes(), content) || res.MAC != h {
						t.Fatal(h, bare, err)
					}
				}
			}
			o.Detached = true
			detached, err := cms.AuthenticateBytes(content, to, o)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := cms.VerifyAuthenticatedDetached(bytes.NewReader(detached), bytes.NewReader(content), keys[:1], nil); err != nil {
				t.Error("detached:", err)
			}
			if _, err := cms.VerifyAuthenticatedDetached(bytes.NewReader(detached), bytes.NewReader(content[1:]), keys[:1], nil); !errors.Is(err, onecrypto.ErrTampered) {
				t.Error("other content:", err)
			}
		}
	}
	key := []cms.RecipientKey{{KEK: testKEK}}
	to = []cms.Recipient{{KEK: testKEK, KeyID: []byte("k")}}
	for _, bare := range []bool{false, true} {
		msg, err := cms.AuthenticateBytes(content, to, &cms.AuthenticateOptions{NoAuthAttributes: bare})
		if err != nil {
			t.Fatal(err)
		}
		read := func(msg []byte) ([]byte, error) {
			var out bytes.Buffer
			_, err := cms.VerifyAuthenticated(&out, bytes.NewReader(msg), key, nil)
			return out.Bytes(), err
		}
		damage(t, msg, read, content)
		wrong := bytes.Clone(testKEK)
		wrong[0] ^= 1
		if _, err := cms.VerifyAuthenticated(nil, bytes.NewReader(msg), []cms.RecipientKey{{KEK: wrong}}, nil); !errors.Is(err, onecrypto.ErrTampered) {
			t.Error("wrong key:", err)
		}
	}
	if err := cms.Authenticate(io.Discard, bytes.NewReader(content), to, &cms.AuthenticateOptions{MAC: crypto.SHA1}); !errors.Is(err, onecrypto.ErrPolicy) {
		t.Error("SHA-1:", err)
	}
}

func TestEncryptedData(t *testing.T) {
	content := sample(70_000)
	for _, n := range []int{16, 24, 32} {
		key := testKEK[:n]
		var streamed bytes.Buffer
		if err := cms.EncryptData(&streamed, bytes.NewReader(content), key, nil); err != nil {
			t.Fatal(err)
		}
		note := cms.Attribute{Type: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}, Values: [][]byte{{0x0c, 1, 'x'}}}
		whole, err := cms.EncryptDataBytes(content, key, &cms.EncryptOptions{UnprotectedAttributes: []cms.Attribute{note}})
		if err != nil {
			t.Fatal(err)
		}
		for _, msg := range [][]byte{streamed.Bytes(), whole} {
			got, res, err := cms.DecryptDataBytes(msg, key, cbc)
			if err != nil || !bytes.Equal(got, content) || res.Authenticated {
				t.Fatal(n, err)
			}
			if got := opensslCMS(t, msg, "-EncryptedData_decrypt", "-inform", "DER", "-secretkey", hex.EncodeToString(key)); got != nil && !bytes.Equal(got, content) {
				t.Error("openssl read other content")
			}
		}
		if theirs := opensslCMS(t, content, "-EncryptedData_encrypt", "-outform", "DER", fmt.Sprintf("-aes-%d-cbc", n*8), "-secretkey", hex.EncodeToString(key)); theirs != nil {
			if got, _, err := cms.DecryptDataBytes(theirs, key, cbc); err != nil || !bytes.Equal(got, content) {
				t.Error("from openssl:", err)
			}
		}
		if _, _, err := cms.DecryptDataBytes(whole, key[:n-1], cbc); err != onecrypto.ErrDecryption {
			t.Error("key length:", err)
		}
	}
	if err := cms.EncryptData(io.Discard, bytes.NewReader(nil), testKEK[:16], &cms.EncryptOptions{Cipher: policy.AES256CBC}); !errors.Is(err, onecrypto.ErrFormat) {
		t.Error("cipher and key:", err)
	}
}

func FuzzClearContent(f *testing.F) {
	to := []cms.Recipient{{KEK: testKEK, KeyID: []byte("k")}}
	compressed, err1 := cms.CompressBytes([]byte("seed"), nil)
	digested, err2 := cms.DigestBytes([]byte("seed"), nil)
	authenticated, err3 := cms.AuthenticateBytes([]byte("seed"), to, nil)
	encrypted, err4 := cms.EncryptDataBytes([]byte("seed"), testKEK, nil)
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		f.Fatal(err)
	}
	for _, seed := range [][]byte{compressed, digested, authenticated, encrypted} {
		f.Add(seed)
	}
	p := policy.Standard()
	p.Limits = policy.Limits{MaxContentSize: 1 << 20, MaxMessageOverhead: 1 << 20, MaxElements: 4096, MaxDecompressedSize: 1 << 20, MaxPBKDF2Iterations: 4096}
	o := &cms.DecryptOptions{AllowUnauthenticated: true, Policy: p}
	keys := []cms.RecipientKey{{KEK: testKEK}}
	f.Fuzz(func(t *testing.T, data []byte) {
		cms.Decompress(io.Discard, bytes.NewReader(data), &cms.DecompressOptions{Policy: p})
		cms.VerifyDigest(io.Discard, bytes.NewReader(data), &cms.VerifyDigestOptions{Policy: p})
		cms.VerifyAuthenticated(io.Discard, bytes.NewReader(data), keys, o)
		cms.DecryptDataBytes(data, testKEK, o)
	})
}

func ExampleCompress() {
	var msg, content bytes.Buffer
	if err := cms.Compress(&msg, bytes.NewReader([]byte("Hello")), nil); err != nil {
		panic(err)
	}
	_, err := cms.Decompress(&content, &msg, nil)
	fmt.Println(content.String(), err)
	// Output: Hello <nil>
}

func ExampleDigest() {
	var msg, content bytes.Buffer
	if err := cms.Digest(&msg, bytes.NewReader([]byte("Hello")), nil); err != nil {
		panic(err)
	}
	res, err := cms.VerifyDigest(&content, &msg, nil)
	fmt.Println(content.String(), res.Hash, err)
	// Output: Hello SHA-256 <nil>
}

func ExampleAuthenticate() {
	kek := make([]byte, 32) // a key both sides hold
	var msg, content bytes.Buffer
	to := []cms.Recipient{{KEK: kek, KeyID: []byte("2026")}}
	if err := cms.Authenticate(&msg, bytes.NewReader([]byte("Hello")), to, nil); err != nil {
		panic(err)
	}
	_, err := cms.VerifyAuthenticated(&content, &msg, []cms.RecipientKey{{KEK: kek}}, nil)
	fmt.Println(content.String(), err)
	// Output: Hello <nil>
}

func ExampleEncryptData() {
	key := make([]byte, 32) // a key both sides hold
	var msg, content bytes.Buffer
	if err := cms.EncryptData(&msg, bytes.NewReader([]byte("Hello")), key, nil); err != nil {
		panic(err)
	}
	// EncryptedData is CBC, which carries no authentication tag.
	_, err := cms.DecryptData(&content, &msg, key, &cms.DecryptOptions{AllowUnauthenticated: true})
	fmt.Println(content.String(), err)
	// Output: Hello <nil>
}
