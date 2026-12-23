package cms_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/policy"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/composite"
	"recursiveai.org/go/onecrypto/lms"
	"recursiveai.org/go/onecrypto/mldsa"
	"recursiveai.org/go/onecrypto/mlkem"
	"recursiveai.org/go/onecrypto/pkcs8"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/slhdsa"
)

func TestPQExamples(t *testing.T) {
	// The messages leave out their certificates, which RFC 9881 has.
	var certificates []*pkix.Certificate
	for _, name := range []string{"rfc9881-0-certificate.der", "rfc9881-1-certificate.der", "rfc9881-2-certificate.der"} {
		c, err := pkix.ParseCertificate(read(t, "pq/"+name), nil)
		if err != nil {
			t.Fatal(name, err)
		}
		certificates = append(certificates, c)
	}
	opts := &cms.VerifyOptions{SignatureOnly: true, PKIXCertificates: certificates}
	for _, name := range []string{"rfc9882-0-cms.der", "rfc9882-1-cms.der", "rfc9882-2-cms.der"} {
		if _, _, err := cms.VerifyBytes(read(t, "pq/"+name), opts); err != nil {
			t.Error(name, err)
		}
	}
	for _, c := range [][2]string{
		{"rfc9936-1-cms.der", "rfc9936-2-private.der"},
		{"composite-kem-1-cms.der", "composite-kem-2-private.der"},
	} {
		key, err := pkcs8.ParsePrivateKey(read(t, "pq/"+c[1]), policy.Limits{})
		if err != nil {
			t.Fatal(c[1], err)
		}
		msg := read(t, "pq/"+c[0])
		plain, res, err := cms.DecryptBytes(msg, []cms.RecipientKey{{Key: key}}, cbc)
		if err != nil || !res.Authenticated || len(plain) == 0 {
			t.Error(c[0], err)
		}
		// The tag, and so the content, no longer checks.
		bad := bytes.Clone(msg)
		bad[len(bad)-1] ^= 1
		if _, _, err := cms.DecryptBytes(bad, []cms.RecipientKey{{Key: key}}, cbc); !errors.Is(err, onecrypto.ErrDecryption) {
			t.Error(c[0], "changed:", err)
		}
	}
}

// pqCertificate certifies pub under a new P-256 authority.
func pqCertificate(t testing.TB, pub crypto.PublicKey, usage x509.KeyUsage) (leaf, root *pkix.Certificate) {
	t.Helper()
	ca, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certify := func(name string, key crypto.PublicKey, parent *pkix.Certificate, extensions ...pkix.Extension) *pkix.Certificate {
		subject, err := pkix.ParseNameString("CN=" + name)
		if err != nil {
			t.Fatal(err)
		}
		public, err := pkix.NewPublicKeyInfo(key)
		if err != nil {
			t.Fatal(err)
		}
		c, err := pkix.CreateCertificate(&pkix.CertificateTemplate{
			Subject: subject, PublicKey: public, Extensions: extensions,
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		}, parent, ca, nil)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	constraints, err := pkix.BasicConstraints{CA: true}.Extension()
	if err != nil {
		t.Fatal(err)
	}
	root = certify("root", &ca.PublicKey, nil, constraints)
	bits, err := pkix.KeyUsageExtension(usage)
	if err != nil {
		t.Fatal(err)
	}
	return certify("leaf", pub, root, bits), root
}

func TestPQSign(t *testing.T) {
	must := func(k crypto.Signer, err error) crypto.Signer {
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	for name, key := range map[string]crypto.Signer{
		"ML-DSA-65":    must(mldsa.GenerateKey(mldsa.MLDSA65())),
		"SLH-DSA":      must(slhdsa.GenerateKey(slhdsa.SHAKE_128f)),
		"composite":    must(composite.GenerateKey(composite.MLDSA87_Ed448_SHAKE256)),
		"composite EC": must(composite.GenerateKey(composite.MLDSA65_ECDSA_P256_SHA512)),
		"HSS": must(lms.GenerateHSSKey(nil, []lms.Params{{Type: lms.SHA256_M32_H5, OTS: lms.SHA256_N32_W8}},
			lms.NewVolatileStore(0))),
	} {
		leaf, root := pqCertificate(t, key.Public(), x509.KeyUsageDigitalSignature)
		opts := &cms.VerifyOptions{PKIXRoots: []*pkix.Certificate{root}, AllowUnknownRevocation: true}
		for _, bare := range []bool{false, true} {
			signer := cms.Signer{PKIXCertificate: leaf, Key: key, NoSignedAttributes: bare}
			msg, err := cms.SignBytes([]byte("a letter"), []cms.Signer{signer}, nil)
			if err != nil {
				t.Fatal(name, bare, err)
			}
			if _, res, err := cms.VerifyBytes(msg, opts); err != nil || !res.Signers[0].Trusted() {
				t.Error(name, bare, err)
			}
			bad := bytes.Clone(msg)
			bad[len(bad)-3] ^= 1
			if _, _, err := cms.VerifyBytes(bad, opts); !errors.Is(err, onecrypto.ErrTampered) {
				t.Error(name, bare, "changed signature:", err)
			}
		}
	}
}

func TestPQEncrypt(t *testing.T) {
	ml, err := mlkem.GenerateKey(mlkem.MLKEM768())
	if err != nil {
		t.Fatal(err)
	}
	both, err := composite.GenerateDecapsulationKey(composite.MLKEM768_X25519_SHA3_256)
	if err != nil {
		t.Fatal(err)
	}
	other, err := mlkem.GenerateKey(mlkem.MLKEM768())
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct{ public, private any }{
		"ML-KEM":    {ml.Public(), ml},
		"composite": {both.Public(), both},
	} {
		leaf, _ := pqCertificate(t, c.public, x509.KeyUsageKeyEncipherment)
		msg, err := cms.EncryptBytes([]byte("a letter"), []cms.Recipient{{PKIXCertificate: leaf}}, nil)
		if err != nil {
			t.Fatal(name, err)
		}
		plain, _, err := cms.DecryptBytes(msg, []cms.RecipientKey{{PKIXCertificate: leaf, Key: c.private}}, cbc)
		if err != nil || string(plain) != "a letter" {
			t.Error(name, err)
		}
		_, _, err = cms.DecryptBytes(msg, []cms.RecipientKey{{PKIXCertificate: leaf, Key: other}}, cbc)
		if !errors.Is(err, onecrypto.ErrDecryption) {
			t.Error(name, "another key:", err)
		}
	}
}

func Example_postQuantum() {
	// An RFC 9936 message for an ML-KEM-512 key.
	file := func(name string) []byte {
		data, err := os.ReadFile("testdata/pq/" + name)
		if err != nil {
			panic(err)
		}
		return data
	}
	key, err := pkcs8.ParsePrivateKey(file("rfc9936-2-private.der"), policy.Limits{})
	if err != nil {
		panic(err)
	}
	_, res, err := cms.DecryptBytes(file("rfc9936-1-cms.der"), []cms.RecipientKey{{Key: key}}, nil)
	fmt.Println(err, res.Cipher, res.Authenticated)

	// An RFC 9882 message signed with ML-DSA-44, whose certificate travels
	// apart.
	certificate, err := pkix.ParseCertificate(file("rfc9881-0-certificate.der"), nil)
	if err != nil {
		panic(err)
	}
	_, verified, err := cms.VerifyBytes(file("rfc9882-0-cms.der"), &cms.VerifyOptions{
		SignatureOnly: true, PKIXCertificates: []*pkix.Certificate{certificate},
	})
	fmt.Println(err, verified.Signers[0].KeyAlgorithm)
	// Output:
	// <nil> AES-128-GCM true
	// <nil> ML-DSA-44
}
