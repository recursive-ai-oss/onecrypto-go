package cms_test

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/policy"
)

func read(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func cert(t testing.TB, name string) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(read(t, name))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func roots(t testing.TB) *cms.VerifyOptions {
	return &cms.VerifyOptions{Roots: []*x509.Certificate{cert(t, "openssl/root.cer")}}
}

// md5Policy is the standard policy with old MD5 signatures allowed.
func md5Policy() *policy.Policy {
	p := policy.Standard()
	p.AllowExistingMD5()
	return p
}

var sigOnly = &cms.VerifyOptions{SignatureOnly: true}

func TestOpenSSLAttached(t *testing.T) {
	content := read(t, "openssl/content.txt")
	for name, weak := range map[string]bool{
		"rsa-sha1": true, "rsa-md5": true, "rsa-sha256": false, "rsa-sha384": false, "rsa-sha512": false,
		"rsa-noattr": false, "rsa-keyid": false, "rsa-stream": false, "rsa-pss": false, "rsa-pss-sha384": false,
		"p256": false, "p256-noattr": false, "p384": false, "p521": false, "ed25519": false, "two-signers": false,
		"cades": false,
	} {
		t.Run(name, func(t *testing.T) {
			msg := read(t, "openssl/"+name+".der")
			opts := roots(t)
			if name == "rsa-md5" {
				if _, _, err := cms.VerifyBytes(msg, opts); !errors.Is(err, onecrypto.ErrPolicy) {
					t.Error("MD5 under the standard policy:", err)
				}
				opts.Policy = md5Policy()
			}
			got, res, err := cms.VerifyBytes(msg, opts)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, content) {
				t.Error("content differs")
			}
			for _, s := range res.Signers {
				if !s.Trusted() || s.Chain != cms.ChainTrusted || s.Revocation != cms.RevocationUnknown ||
					s.Certificate == nil || (len(s.Warnings) > 0) != weak {
					t.Errorf("signer: %+v", s)
				}
			}
			// The streaming reader agrees, also when bytes arrive one at a time.
			var out bytes.Buffer
			if _, err := cms.Verify(&out, iotest.OneByteReader(bytes.NewReader(msg)), opts); err != nil {
				t.Fatal("stream:", err)
			}
			if !bytes.Equal(out.Bytes(), content) {
				t.Error("streamed content differs")
			}
			// Attached content cannot be replaced from outside.
			if _, err := cms.VerifyDetached(bytes.NewReader(msg), bytes.NewReader(content), sigOnly); !errors.Is(err, onecrypto.ErrFormat) {
				t.Error("VerifyDetached of an attached message:", err)
			}
		})
	}
}

func TestOpenSSLDetached(t *testing.T) {
	content := read(t, "openssl/content.txt")
	for _, name := range []string{"rsa-detached", "rsa-noattr-detached", "p256-detached", "ed25519-detached"} {
		msg := read(t, "openssl/"+name+".der")
		res, err := cms.VerifyDetached(bytes.NewReader(msg), iotest.OneByteReader(bytes.NewReader(content)), roots(t))
		if err != nil || !res.Detached || !res.Signers[0].Trusted() {
			t.Fatal(name, err)
		}
		changed := bytes.Clone(content)
		changed[0] ^= 1
		_, err = cms.VerifyDetached(bytes.NewReader(msg), bytes.NewReader(changed), roots(t))
		if !errors.Is(err, onecrypto.ErrTampered) {
			t.Error(name, "changed content:", err)
		}
		if _, _, err := cms.VerifyBytes(msg, roots(t)); !errors.Is(err, onecrypto.ErrFormat) {
			t.Error(name, "without content:", err)
		}
		if _, err := cms.Verify(nil, bytes.NewReader(msg), roots(t)); !errors.Is(err, onecrypto.ErrFormat) {
			t.Error(name, "without content, streaming:", err)
		}
		broken := errors.New("broken reader")
		if _, err := cms.VerifyDetached(bytes.NewReader(msg), iotest.ErrReader(broken), roots(t)); !errors.Is(err, broken) {
			t.Error(name, "reader error:", err)
		}
	}
}

func TestTrust(t *testing.T) {
	msg := read(t, "openssl/rsa-sha256.der")
	check := func(what string, opts *cms.VerifyOptions, want cms.ChainStatus) {
		t.Helper()
		content, res, err := cms.VerifyBytes(msg, opts)
		if !errors.Is(err, onecrypto.ErrPolicy) || content != nil {
			t.Errorf("%s: %v", what, err)
		}
		if res == nil || !res.Signers[0].SignatureValid || res.Signers[0].Trusted() || res.Signers[0].Chain != want {
			t.Errorf("%s: result %+v", what, res.Signers[0])
		}
	}
	check("no options", nil, cms.ChainNotChecked)
	other := &cms.VerifyOptions{Roots: []*x509.Certificate{cert(t, "openssl/other.cer")}}
	check("other root", other, cms.ChainUntrusted)
	early := roots(t)
	early.Time = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	check("before validity", early, cms.ChainUntrusted)
	usage := roots(t)
	usage.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
	check("wrong extended usage", usage, cms.ChainUntrusted)
	email := roots(t)
	email.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection}
	if _, _, err := cms.VerifyBytes(msg, email); err != nil {
		t.Error("email protection:", err)
	}
	// A certificate whose key usage does not allow signing is not trusted.
	msg = read(t, "openssl/no-signing-usage.der")
	check("key usage", roots(t), cms.ChainUntrusted)

	msg = read(t, "openssl/rsa-nocerts.der")
	if _, _, err := cms.VerifyBytes(msg, roots(t)); !errors.Is(err, onecrypto.ErrWrongKey) {
		t.Error("no certificate:", err)
	}
	withCert := roots(t)
	withCert.Certificates = []*x509.Certificate{cert(t, "openssl/rsa.cer")}
	if _, _, err := cms.VerifyBytes(msg, withCert); err != nil {
		t.Error("certificate supplied:", err)
	}
}

// Changing any one bit of a message either makes verification fail or leaves
// what was verified as it was.
func TestBitFlips(t *testing.T) {
	content := read(t, "openssl/content.txt")
	opts := roots(t)
	for _, name := range []string{"rsa-sha256", "rsa-pss", "p256", "p256-noattr", "ed25519", "cades", "rsa-stream"} {
		msg := read(t, "openssl/"+name+".der")
		for i := range msg {
			changed := bytes.Clone(msg)
			changed[i] ^= 1 << (i % 8)
			got, res, err := cms.VerifyBytes(changed, opts)
			if err == nil && (!bytes.Equal(got, content) || !res.ContentType.Equal(cms.OIDData)) {
				t.Fatalf("%s: accepted other content after flipping byte %d", name, i)
			}
			var out bytes.Buffer
			if _, err := cms.Verify(&out, bytes.NewReader(changed), opts); err == nil && !bytes.Equal(out.Bytes(), content) {
				t.Fatalf("%s: stream accepted other content after flipping byte %d", name, i)
			}
		}
		for n := range msg {
			if _, _, err := cms.VerifyBytes(msg[:n], opts); !errors.Is(err, onecrypto.ErrFormat) {
				t.Fatalf("%s truncated at %d: %v", name, n, err)
			}
			if _, err := cms.Verify(nil, bytes.NewReader(msg[:n]), opts); !errors.Is(err, onecrypto.ErrFormat) {
				t.Fatalf("%s truncated at %d, stream: %v", name, n, err)
			}
		}
		if _, err := cms.Verify(nil, bytes.NewReader(append(bytes.Clone(msg), 0)), opts); !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("%s: trailing data: %v", name, err)
		}
	}
}

// RFC 4134: published examples of signed messages.
func TestRFC4134(t *testing.T) {
	content := read(t, "rfc4134/ExContent.bin")
	for _, name := range []string{"4.2", "4.5"} {
		msg := read(t, "rfc4134/"+name+".bin")
		sd, err := cms.ParseSignedData(msg, policy.Limits{})
		if err != nil {
			t.Fatal(name, err)
		}
		var res *cms.Result
		if sd.Detached {
			res, err = sd.VerifyDetached(bytes.NewReader(content), sigOnly)
		} else {
			if !bytes.Equal(sd.Content, content) {
				t.Error(name, "content")
			}
			res, err = sd.Verify(sigOnly)
		}
		if err != nil {
			t.Fatal(name, err)
		}
		if len(res.Signers[0].Warnings) == 0 || res.Signers[0].DigestAlgorithm != policy.SHA1 {
			t.Error(name, "SHA-1 and a 1024-bit key are not flagged")
		}
	}
	// DSA signatures are not read.
	for _, name := range []string{"4.1", "4.3", "4.6", "4.7"} {
		sd, err := cms.ParseSignedData(read(t, "rfc4134/"+name+".bin"), policy.Limits{})
		if err != nil {
			t.Fatal(name, err)
		}
		if sd.Detached {
			_, err = sd.VerifyDetached(bytes.NewReader(content), sigOnly)
		} else {
			_, err = sd.Verify(sigOnly)
		}
		if !errors.Is(err, onecrypto.ErrUnsupported) {
			t.Error(name, err)
		}
	}
	// 4.11 is a certificates-only message.
	sd, err := cms.ParseSignedData(read(t, "rfc4134/4.11.bin"), policy.Limits{})
	if err != nil || len(sd.Signers) != 0 || len(sd.Certificates) == 0 {
		t.Fatal("4.11", err)
	}
	if res, err := sd.Verify(sigOnly); !errors.Is(err, cms.ErrNoSigners) || res == nil || len(res.Signers) != 0 {
		t.Error("4.11:", err)
	}
	// The others parse.
	for _, name := range []string{"4.4", "4.10"} {
		if _, err := cms.ParseSignedData(read(t, "rfc4134/"+name+".bin"), policy.Limits{}); err != nil {
			t.Error(name, err)
		}
	}
}

func TestCertificatesOnly(t *testing.T) {
	want := []*x509.Certificate{cert(t, "openssl/rsa.cer"), cert(t, "openssl/root.cer")}
	crl := read(t, "rfc4134/CarlRSACRLForAll.crl")
	ours, err := cms.CertificatesOnly(want, [][]byte{crl})
	if err != nil {
		t.Fatal(err)
	}
	for name, msg := range map[string][]byte{"ours": ours, "openssl": read(t, "openssl/certs-only.der")} {
		sd, err := cms.ParseSignedData(msg, policy.Limits{})
		if err != nil || len(sd.Certificates) != 2 || len(sd.Signers) != 0 {
			t.Fatal(name, err)
		}
		if name == "ours" && (len(sd.CRLs) != 1 || !bytes.Equal(sd.CRLs[0], crl)) {
			t.Error("revocation list not carried")
		}
		content, res, err := cms.VerifyBytes(msg, roots(t))
		if !errors.Is(err, cms.ErrNoSigners) || content != nil || len(res.Certificates) != 2 {
			t.Error(name, err)
		}
		res, err = cms.Verify(nil, bytes.NewReader(msg), roots(t))
		if !errors.Is(err, cms.ErrNoSigners) || len(res.Certificates) != 2 {
			t.Error(name, "stream:", err)
		}
	}
	if _, err := cms.CertificatesOnly(nil, [][]byte{{1}}); !errors.Is(err, onecrypto.ErrFormat) {
		t.Error(err)
	}
}

func TestLimitsAndPolicy(t *testing.T) {
	msg := read(t, "openssl/two-signers.der")
	for name, l := range map[string]policy.Limits{
		"signers":      {MaxSigners: 1},
		"certificates": {MaxCertificates: 1},
		"attributes":   {MaxAttributes: 1},
		"depth":        {MaxDepth: 3},
		"content":      {MaxContentSize: 5},
	} {
		if _, err := cms.ParseSignedData(msg, l); !errors.Is(err, onecrypto.ErrLimit) {
			t.Error(name, err)
		}
	}
	p := policy.Standard()
	p.Limits.MaxMessageOverhead = 100
	_, err := cms.Verify(nil, bytes.NewReader(msg), &cms.VerifyOptions{SignatureOnly: true, Policy: p})
	if !errors.Is(err, onecrypto.ErrLimit) {
		t.Error("overhead:", err)
	}
	strict := roots(t)
	strict.Policy = policy.Strict()
	if _, _, err := cms.VerifyBytes(read(t, "openssl/rsa-sha1.der"), strict); !errors.Is(err, onecrypto.ErrPolicy) {
		t.Error("SHA-1 under Strict:", err)
	}
}

func TestNotImplemented(t *testing.T) {
	signer := cms.Signer{Certificate: cert(t, "openssl/rsa.cer")}
	var out bytes.Buffer
	for name, err := range map[string]error{
		"Sign":       cms.Sign(&out, strings.NewReader("x"), []cms.Signer{signer}, nil),
		"Encrypt":    cms.Encrypt(&out, strings.NewReader("x"), nil, nil),
		"Compress":   cms.Compress(&out, strings.NewReader("x")),
		"Decompress": cms.Decompress(&out, strings.NewReader("x"), nil),
	} {
		if !errors.Is(err, onecrypto.ErrUnsupported) {
			t.Error(name, err)
		}
	}
	if _, err := cms.Decrypt(io.Discard, strings.NewReader("x"), nil, nil); !errors.Is(err, onecrypto.ErrUnsupported) {
		t.Error("Decrypt:", err)
	}
	if out.Len() != 0 {
		t.Error("something was written")
	}
}

func TestDigestAlgorithmAndAttributes(t *testing.T) {
	signer := func(name string, h crypto.Hash) cms.Signer {
		return cms.Signer{Certificate: cert(t, "openssl/"+name+".cer"), Digest: h}
	}
	alg, err := cms.MICAlg(signer("rsa", 0), signer("p256", crypto.SHA512), signer("rsa", 0))
	if err != nil || alg != "sha-256,sha-512" {
		t.Error(alg, err)
	}
	if _, err := signer("rsa", crypto.SHA1).DigestAlgorithm(); !errors.Is(err, onecrypto.ErrPolicy) {
		t.Error("SHA-1:", err)
	}
	s := signer("rsa", 0)
	for name, attrs := range map[string][]cms.Attribute{
		"content type": {{Type: cms.OIDAttributeContentType, Values: [][]byte{{5, 0}}}},
		"signing time": {{Type: cms.OIDAttributeSigningTime, Values: [][]byte{{5, 0}}}},
		"duplicate": {{Type: cms.OIDAttributeSMIMECapabilities, Values: [][]byte{{0x30, 0}}},
			{Type: cms.OIDAttributeSMIMECapabilities, Values: [][]byte{{0x30, 0}}}},
		"no value": {{Type: cms.OIDAttributeSMIMECapabilities}},
	} {
		s.SignedAttributes = attrs
		if err := cms.Sign(io.Discard, strings.NewReader(""), []cms.Signer{s}, nil); !errors.Is(err, onecrypto.ErrFormat) {
			t.Error(name, err)
		}
	}
	s.SignedAttributes = []cms.Attribute{{Type: cms.OIDAttributeSMIMECapabilities, Values: [][]byte{{0x30, 0}}}}
	if err := cms.Sign(io.Discard, strings.NewReader(""), []cms.Signer{s}, nil); !errors.Is(err, onecrypto.ErrUnsupported) {
		t.Error("allowed attribute:", err)
	}

	// Signed attributes of a read message are available as raw values.
	sd, err := cms.ParseSignedData(read(t, "openssl/rsa-sha256.der"), policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	si := sd.Signers[0]
	if v, ok := si.SignedAttribute(cms.OIDAttributeSMIMECapabilities); !ok || len(v) != 1 || v[0][0] != 0x30 {
		t.Error("SMIMECapabilities not readable")
	}
	if when, ok := si.SigningTime(); !ok || when.Year() < 2026 {
		t.Error("signing time", when, ok)
	}
}

func seeds(f *testing.F) {
	for _, dir := range []string{"openssl", "rfc4134", "algorithms"} {
		entries, err := os.ReadDir("testdata/" + dir)
		if err != nil {
			f.Fatal(err)
		}
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".der") || strings.HasSuffix(e.Name(), ".bin") {
				f.Add(read(f, dir+"/"+e.Name()))
			}
		}
	}
}

func FuzzParseSignedData(f *testing.F) {
	seeds(f)
	limits := policy.Limits{MaxContentSize: 1 << 20, MaxMessageOverhead: 1 << 20, MaxElements: 4096}
	f.Fuzz(func(t *testing.T, data []byte) {
		cms.ParseContentInfo(data, limits)
		sd, err := cms.ParseSignedData(data, limits)
		if err != nil {
			return
		}
		if sd.Detached {
			sd.VerifyDetached(strings.NewReader("content"), sigOnly)
		} else {
			sd.Verify(sigOnly)
		}
	})
}

// The streaming reader accepts nothing the in-memory reader rejects.
func FuzzVerify(f *testing.F) {
	seeds(f)
	p := policy.Standard()
	p.Limits = policy.Limits{MaxContentSize: 1 << 20, MaxMessageOverhead: 1 << 20, MaxElements: 4096}
	opts := &cms.VerifyOptions{SignatureOnly: true, Policy: p, Time: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}
	f.Fuzz(func(t *testing.T, data []byte) {
		var out bytes.Buffer
		if _, err := cms.Verify(&out, bytes.NewReader(data), opts); err != nil {
			return
		}
		content, _, err := cms.VerifyBytes(data, opts)
		if err != nil || !bytes.Equal(content, out.Bytes()) {
			t.Fatalf("readers disagree: %v", err)
		}
	})
}
