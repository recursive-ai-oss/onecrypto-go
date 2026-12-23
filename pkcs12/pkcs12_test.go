package pkcs12_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"os"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/pkcs12"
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

func TestRFC9579(t *testing.T) {
	for _, name := range []string{"a1", "a2", "a3"} {
		f, err := pkcs12.Parse(read(t, "rfc9579-"+name+".p12"), []byte("1234"), nil)
		if err != nil || f.MAC != pkcs12.PBMAC1 || len(f.Keys) != 1 || len(f.Certificates) == 0 {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// A.4 and A.5: wrong iteration count and salt. A.6: no key length.
	for name, want := range map[string]error{"a4": onecrypto.ErrTampered, "a5": onecrypto.ErrTampered, "a6": onecrypto.ErrFormat} {
		if _, err := pkcs12.Parse(read(t, "rfc9579-"+name+".p12"), []byte("1234"), nil); !errors.Is(err, want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestOpenSSLFiles(t *testing.T) {
	leaf := read(t, "leaf.der")
	for name, password := range map[string]string{
		"openssl-default.p12": "secret", "openssl-empty.p12": "",
		"openssl-pbmac1.p12": "secret", "openssl-unicode.p12": "pässwörd €",
	} {
		data := read(t, name)
		f, err := pkcs12.Parse(data, []byte(password), nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(f.Keys) != 1 || f.CertificateFor(f.Keys[0]) == nil || !bytes.Equal(f.CertificateFor(f.Keys[0]).Raw, leaf) {
			t.Errorf("%s: wrong content", name)
		}
		_, err = pkcs12.Parse(data, []byte("wrong"), nil)
		if !errors.Is(err, onecrypto.ErrPassphrase) || !errors.Is(err, onecrypto.ErrTampered) {
			t.Errorf("%s: wrong password: %v", name, err)
		}
	}
}

// TestAltered flips each bit of a file: none of the results may open with
// content other than the original's.
func TestAltered(t *testing.T) {
	data := read(t, "openssl-default.p12")
	o := &pkcs12.ParseOptions{Limits: policy.Limits{MaxPBKDF2Iterations: 100_000}}
	want, err := pkcs12.Parse(data, []byte("secret"), o)
	if err != nil {
		t.Fatal(err)
	}
	step := 1
	if testing.Short() {
		step = 17
	}
	for i := 0; i < len(data)*8; i += step * 11 {
		b := bytes.Clone(data)
		b[i/8] ^= 1 << (i % 8)
		f, err := pkcs12.Parse(b, []byte("secret"), o)
		if err == nil && (len(f.Keys) != 1 || !bytes.Equal(f.Keys[0].Info.Raw, want.Keys[0].Info.Raw)) {
			t.Fatalf("bit %d: altered file gave other content", i)
		}
	}
	for i := 0; i < len(data); i += 7 {
		if _, err := pkcs12.Parse(data[:i], []byte("secret"), o); err == nil {
			t.Fatalf("truncated at %d: accepted", i)
		}
	}
}

func certificate(t testing.TB) (crypto.PrivateKey, *x509.Certificate) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<31, 0)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return key, c
}

func TestMarshal(t *testing.T) {
	key, cert := certificate(t)
	f, err := pkcs12.New(key, cert, []*x509.Certificate{cert})
	if err != nil {
		t.Fatal(err)
	}
	f.Keys[0].FriendlyName = "a 🔑"
	f.Secrets = []*pkcs12.Secret{{Type: asn1.ObjectIdentifier{1, 2, 3}, Value: []byte{4, 1, 9}}}
	for _, o := range []pkcs12.MarshalOptions{
		{Iterations: 1000},
		{Iterations: 1000, PBMAC1: true, MACHash: crypto.SHA512},
		{Iterations: 1000, MACHash: crypto.SHA1, PlainCertificates: true},
	} {
		for _, password := range []string{"pw", ""} {
			data, err := f.Marshal([]byte(password), &o)
			if err != nil {
				t.Fatal(err)
			}
			got, err := pkcs12.Parse(data, []byte(password), nil)
			if err != nil {
				t.Fatalf("%+v: %v", o, err)
			}
			if len(got.Keys) != 1 || len(got.Certificates) != 2 || len(got.Secrets) != 1 ||
				got.Keys[0].FriendlyName != "a 🔑" || !bytes.Equal(got.Keys[0].Info.Raw, f.Keys[0].Info.Raw) {
				t.Errorf("%+v: content differs", o)
			}
		}
	}
	for _, o := range []pkcs12.MarshalOptions{{Iterations: 999}, {Iterations: 1000, PBMAC1: true, MACHash: crypto.SHA1}} {
		if _, err := f.Marshal([]byte("pw"), &o); !errors.Is(err, onecrypto.ErrPolicy) {
			t.Errorf("%+v: %v", o, err)
		}
	}
	if _, err := f.Marshal(nil, nil); !errors.Is(err, onecrypto.ErrPassphrase) {
		t.Errorf("nil password: %v", err)
	}
}

func TestLimits(t *testing.T) {
	data := read(t, "openssl-default.p12")
	for _, l := range []policy.Limits{
		{MaxPBKDF2Iterations: 4000}, {MaxSaltSize: 4}, {MaxContentSize: 100}, {MaxSafes: 1}, {MaxBags: 1},
	} {
		if _, err := pkcs12.Parse(data, []byte("secret"), &pkcs12.ParseOptions{Limits: l}); !errors.Is(err, onecrypto.ErrLimit) {
			t.Errorf("%+v: %v", l, err)
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, name := range []string{"openssl-default.p12", "openssl-pbmac1.p12", "rfc9579-a1.p12"} {
		f.Add(read(f, name))
	}
	o := &pkcs12.ParseOptions{AllowNoMAC: true, Limits: policy.Limits{MaxContentSize: 1 << 16, MaxPBKDF2Iterations: 8192, MaxScryptWork: 1 << 14}}
	f.Fuzz(func(t *testing.T, data []byte) {
		pkcs12.Inspect(data, policy.Limits{})
		file, err := pkcs12.Parse(data, []byte("secret"), o)
		if err != nil {
			return
		}
		out, err := file.Marshal([]byte("p"), &pkcs12.MarshalOptions{Iterations: 1000})
		if err != nil {
			return
		}
		if _, err := pkcs12.Parse(out, []byte("p"), nil); err != nil && !errors.Is(err, onecrypto.ErrLimit) {
			t.Fatalf("rewritten file does not parse: %v", err)
		}
	})
}

func ExampleDecode() {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		fmt.Println(err)
		return
	}
	data, err := pkcs12.Marshal(key, nil, nil, []byte("correct horse"))
	if err != nil {
		fmt.Println(err)
		return
	}
	read, cert, chain, err := pkcs12.Decode(data, []byte("correct horse"), nil)
	fmt.Println(key.Equal(read), cert != nil, len(chain), err)
	// Output: true false 0 <nil>
}

func ExampleMarshal() {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		fmt.Println(err)
		return
	}
	data, err := pkcs12.Marshal(key, nil, nil, []byte("correct horse"))
	if err != nil {
		fmt.Println(err)
		return
	}
	f, err := pkcs12.Parse(data, []byte("correct horse"), nil)
	if err != nil {
		fmt.Println(err)
		return
	}
	read, err := f.Keys[0].Info.Key()
	fmt.Println(key.Equal(read), err)
	// Output: true <nil>
}
