package pkix_test

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/composite"
	"recursiveai.org/go/onecrypto/lms"
	"recursiveai.org/go/onecrypto/mldsa"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/slhdsa"
)

func pqCertificate(t *testing.T, data []byte) *pkix.Certificate {
	t.Helper()
	c, err := pkix.ParseCertificate(data, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// signed checks a certificate under its issuer, and that a changed copy fails.
func signed(t *testing.T, name string, c, issuer *pkix.Certificate, kind pkix.KeyType) {
	t.Helper()
	if got := c.PublicKey.KeyType(); got != kind {
		t.Errorf("%s: key type %s", name, got)
	}
	key, err := c.PublicKey.Key()
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	again, err := pkix.NewPublicKeyInfo(key)
	if err != nil || !bytes.Equal(again.Raw, c.PublicKey.Raw) {
		t.Errorf("%s: the key is written differently: %v", name, err)
	}
	if _, err := c.VerifySignature(issuer.PublicKey, nil); err != nil {
		t.Errorf("%s: %v", name, err)
	}
	c.Signature[len(c.Signature)-1] ^= 1
	if _, err := c.VerifySignature(issuer.PublicKey, nil); !errors.Is(err, onecrypto.ErrTampered) {
		t.Errorf("%s with a changed signature: %v", name, err)
	}
	c.Signature[len(c.Signature)-1] ^= 1
	c.SignatureAlgorithm.Parameters = []byte{5, 0}
	if _, err := c.VerifySignature(issuer.PublicKey, nil); !errors.Is(err, onecrypto.ErrFormat) {
		t.Errorf("%s with NULL parameters: %v", name, err)
	}
}

// The example certificates of RFC 9881, 9935, 9909 and 9802.
func TestPostQuantumCertificates(t *testing.T) {
	load := func(name string) *pkix.Certificate {
		b, err := os.ReadFile("testdata/" + name + ".cert.der")
		if err != nil {
			t.Fatal(err)
		}
		return pqCertificate(t, b)
	}
	for name, kind := range map[string]pkix.KeyType{
		"mldsa": pkix.KeyMLDSA, "slhdsa": pkix.KeySLHDSA, "hss": pkix.KeyHSSLMS,
		"xmss": pkix.KeyXMSS, "xmssmt": pkix.KeyXMSSMT,
	} {
		signed(t, name, load(name), load(name), kind)
	}
	signed(t, "mlkem", load("mlkem"), load("mlkem-issuer"), pkix.KeyMLKEM)
	// An ML-DSA signature is not one of an SLH-DSA key.
	if _, err := load("mldsa").VerifySignature(load("slhdsa").PublicKey, nil); !errors.Is(err, onecrypto.ErrWrongKey) {
		t.Error(err)
	}
}

// The certificates of the composite drafts' test vectors.
func TestCompositeCertificates(t *testing.T) {
	b, err := os.ReadFile("testdata/composite.json")
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]struct{ Certificate string }
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	parse := func(name string) *pkix.Certificate {
		b, err := hex.DecodeString(v[name].Certificate)
		if err != nil {
			t.Fatal(err)
		}
		return pqCertificate(t, b)
	}
	for name := range v {
		switch {
		case name == "kem-ca":
		case name[2:4] == "KE":
			signed(t, name, parse(name), parse("kem-ca"), pkix.KeyCompositeMLKEM)
		default:
			signed(t, name, parse(name), parse(name), pkix.KeyCompositeMLDSA)
			c := parse(name)
			if _, err := c.PublicKey.Key(); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// Signing with post-quantum keys, at once and in two steps, and what a public
// key of the hash-based algorithms has to look like.
func TestPostQuantumSigning(t *testing.T) {
	mlkey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	slhkey, err := slhdsa.GenerateKey(nil, slhdsa.SHA2_128f)
	if err != nil {
		t.Fatal(err)
	}
	both, err := composite.GenerateKey(composite.MLDSA44_Ed25519_SHA512)
	if err != nil {
		t.Fatal(err)
	}
	hbs, err := lms.GenerateHSSKey(nil, []lms.Params{{Type: 5, OTS: 4}}, &lms.MemoryStore{})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []crypto.Signer{mlkey, slhkey, both, hbs} {
		spki, err := pkix.NewPublicKeyInfo(key.Public())
		if err != nil {
			t.Fatal(err)
		}
		template := &pkix.RequestTemplate{}
		if template.Subject, err = pkix.ParseNameString("CN=post-quantum"); err != nil {
			t.Fatal(err)
		}
		r, err := pkix.CreateRequest(template, key, nil)
		if err != nil {
			t.Fatalf("%T: %v", key, err)
		}
		if _, err := r.PublicKey.Verify(r.SignatureAlgorithm, r.RawTBS, r.Signature, nil); err != nil {
			t.Fatalf("%T: %v", key, err)
		}
		p, err := pkix.PrepareRequest(template, spki, nil)
		if err != nil {
			t.Fatal(err)
		}
		state, err := p.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		if p, err = pkix.ParsePrepared(state); err != nil {
			t.Fatalf("%T: %v", key, err)
		}
		signature, err := key.Sign(rand.Reader, p.ToSign(), p.SignerOpts())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.CompleteRequest(signature); err != nil {
			t.Fatalf("%T: %v", key, err)
		}
		if _, err := pkix.CreateRequest(template, key, &pkix.SignatureOptions{Hash: crypto.SHA256}); !errors.Is(err, onecrypto.ErrWrongKey) {
			t.Errorf("%T with a hash: %v", key, err)
		}
		if _, ok := key.(*lms.HSSPrivateKey); ok {
			// A cut key is refused as a key, not taken and failed later.
			spki.PublicKey = spki.PublicKey[:len(spki.PublicKey)-1]
			if _, err := spki.Key(); !errors.Is(err, onecrypto.ErrFormat) {
				t.Errorf("cut HSS key: %v", err)
			}
		}
	}
}

func TestMalformedHashBasedKeys(t *testing.T) {
	for _, name := range []string{"hss", "xmss", "xmssmt"} {
		b, err := os.ReadFile("testdata/" + name + ".cert.der")
		if err != nil {
			t.Fatal(err)
		}
		info := pqCertificate(t, b).PublicKey
		good := info.PublicKey
		for _, bad := range [][]byte{nil, good[:4], good[:len(good)-1], append(bytes.Clone(good), 0), bytes.Repeat([]byte{0xff}, len(good))} {
			info.PublicKey = bad
			if k, err := info.Key(); !errors.Is(err, onecrypto.ErrFormat) {
				t.Errorf("%s of %d bytes: %T, %v", name, len(bad), k, err)
			}
		}
	}
}
