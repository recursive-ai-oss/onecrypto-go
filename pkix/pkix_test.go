package pkix_test

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/pkix"
)

func certFiles(t testing.TB) map[string][]byte {
	out := map[string][]byte{}
	for _, pattern := range []string{"../cms/testdata/rfc4134/*.cer", "../cms/testdata/openssl/*.cer"} {
		names, err := filepath.Glob(pattern)
		if err != nil || len(names) == 0 {
			t.Fatal("no certificates", err)
		}
		for _, n := range names {
			b, err := os.ReadFile(n)
			if err != nil {
				t.Fatal(err)
			}
			out[filepath.ToSlash(n)] = b
		}
	}
	return out
}

// Every field agrees with crypto/x509 where that package reads the
// certificate.
func TestAgainstX509(t *testing.T) {
	compared := 0
	for name, data := range certFiles(t) {
		c, err := pkix.ParseCertificate(data, nil)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		x, err := x509.ParseCertificate(data)
		if err != nil {
			if _, err := c.X509(); !errors.Is(err, onecrypto.ErrUnsupported) {
				t.Error(name, err)
			}
			continue
		}
		compared++
		if !bytes.Equal(c.Raw, x.Raw) || !bytes.Equal(c.RawTBS, x.RawTBSCertificate) || c.Version != x.Version ||
			c.SerialNumber.Cmp(x.SerialNumber) != 0 || !bytes.Equal(c.Issuer.Raw, x.RawIssuer) ||
			!bytes.Equal(c.Subject.Raw, x.RawSubject) || !c.NotBefore.Equal(x.NotBefore) || !c.NotAfter.Equal(x.NotAfter) ||
			!bytes.Equal(c.PublicKey.Raw, x.RawSubjectPublicKeyInfo) || len(c.Extensions) != len(x.Extensions) ||
			!bytes.Equal(c.Signature, x.Signature) {
			t.Errorf("%s: fields differ", name)
		}
		if id, _ := c.SubjectKeyID(); !bytes.Equal(id, x.SubjectKeyId) {
			t.Errorf("%s: subject key id", name)
		}
		if usage, _, err := c.KeyUsage(); err != nil || usage != x.KeyUsage {
			t.Errorf("%s: key usage %v, want %v (%v)", name, usage, x.KeyUsage, err)
		}
		if c.Subject.PKIX().CommonName != x.Subject.CommonName {
			t.Errorf("%s: common name", name)
		}
		if back, err := pkix.FromX509(x); err != nil || !bytes.Equal(back.Raw, c.Raw) {
			t.Error(name, err)
		}
	}
	if compared < 8 {
		t.Fatal("compared only", compared)
	}
}

func TestMalformed(t *testing.T) {
	data := certFiles(t)["../cms/testdata/openssl/rsa.cer"]
	for n := range len(data) {
		if _, err := pkix.ParseCertificate(data[:n], nil); !errors.Is(err, onecrypto.ErrFormat) {
			t.Fatalf("truncated at %d: %v", n, err)
		}
	}
	if _, err := pkix.ParseCertificate(append(bytes.Clone(data), 0), nil); !errors.Is(err, onecrypto.ErrFormat) {
		t.Error("trailing data:", err)
	}
	// The result does not alias the caller's buffer.
	buf := bytes.Clone(data)
	c, err := pkix.ParseCertificate(buf, nil)
	if err != nil {
		t.Fatal(err)
	}
	clear(buf)
	if !bytes.Equal(c.Raw, data) {
		t.Error("result aliases the input")
	}
}

func FuzzParseCertificate(f *testing.F) {
	for _, b := range certFiles(f) {
		f.Add(b)
	}
	for _, name := range []string{"mldsa", "mlkem", "hss", "xmss", "xmssmt"} {
		b, err := os.ReadFile("testdata/" + name + ".cert.der")
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := pkix.ParseCertificate(data, nil)
		if err != nil {
			return
		}
		_ = c.Subject.String()
		_ = c.Issuer.PKIX()
		c.KeyUsage()
		c.SubjectKeyID()
		c.PublicKey.Key()
		if again, err := pkix.ParseCertificate(c.Raw, nil); err != nil || !bytes.Equal(again.RawTBS, c.RawTBS) {
			t.Fatal("re-parse", err)
		}
	})
}

func FuzzParseName(f *testing.F) {
	for _, b := range certFiles(f) {
		if c, err := pkix.ParseCertificate(b, nil); err == nil {
			f.Add(c.Subject.Raw)
		}
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if n, err := pkix.ParseName(data); err == nil {
			_ = n.String()
			_ = n.PKIX()
		}
		pkix.ParsePublicKeyInfo(data)
	})
}

func ExampleParseCertificate() {
	data, err := os.ReadFile("../cms/testdata/rfc4134/AliceRSASignByCarl.cer")
	if err != nil {
		fmt.Println(err)
		return
	}
	c, err := pkix.ParseCertificate(data, nil)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(c.Subject)
	fmt.Println(c.Issuer)
	// Output:
	// CN=AliceRSA
	// CN=CarlRSA
}
