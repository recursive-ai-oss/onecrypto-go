package inventory

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/pkcs12"
	"recursiveai.org/go/onecrypto/pkcs8"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/scrypt"
)

func protectedKey(t *testing.T, opts *pkcs8.EncryptOptions) []byte {
	t.Helper()
	plain, err := pkcs8.Marshal(newECDSA(t))
	if err != nil {
		t.Fatal(err)
	}
	data, err := pkcs8.Encrypt(plain, []byte("secret"), opts)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: data})
}

func keyStore(t *testing.T, opts *pkcs12.MarshalOptions) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "store"},
		NotBefore: time.Now(), NotAfter: time.Now().AddDate(1, 0, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	file, err := pkcs12.New(key, cert, nil)
	if err != nil {
		t.Fatal(err)
	}
	data, err := file.Marshal([]byte("secret"), opts)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func zipOf(t *testing.T, files ...[]byte) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for i, data := range files {
		w, err := z.Create(fmt.Sprintf("%02d.key", i))
		if err == nil {
			_, err = w.Write(data)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func scanWith(t *testing.T, data []byte, opts Options) *Report {
	t.Helper()
	opts.Password = []byte("secret")
	r, err := ScanBytes(context.Background(), "in", data, &opts)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func issues(r *Report, kind IssueKind) (n int) {
	for _, i := range r.Issues {
		if i.Kind == kind {
			n++
		}
	}
	return n
}

// Every one of the 64 items that may be unlocked by default fits in the default
// total at the cost common tools, and this module, give a new file.
func TestDefaultPasswordWorkOpensHonestFiles(t *testing.T) {
	files := map[string][]byte{
		"pkcs8 written here":  protectedKey(t, nil),
		"scrypt written here": protectedKey(t, &pkcs8.EncryptOptions{Scrypt: &scrypt.Params{}}),
		"pkcs12 written here": keyStore(t, nil),
	}
	for _, name := range []string{"openssl-pbkdf2.pem", "openssl-scrypt.pem", "openssl.p12", "sshkeygen-pkcs8.pem"} {
		data, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = data
	}
	for name, data := range files {
		s := newScanner(context.Background(), &Options{Password: []byte("secret")})
		s.item("in", data, 0)
		spent := s.o.MaxPasswordWork - s.work.Left
		if len(s.report.Issues) != 0 || spent <= 0 {
			t.Errorf("%s: spent %d, issues %v", name, spent, s.report.Issues)
		}
		if n := int64(s.o.MaxUnlocks); n != 64 || n*spent > s.o.MaxPasswordWork {
			t.Errorf("%s: %d items of %d units do not fit in %d", name, n, spent, s.o.MaxPasswordWork)
		}
	}
}

// A small archive of many keys costs no more than the total, however many it
// holds, and every key left closed is still listed, with the reason.
func TestPasswordWorkIsSharedByAScan(t *testing.T) {
	for name, tc := range map[string]struct {
		opts  *pkcs8.EncryptOptions
		total int64
	}{
		"pbkdf2": {&pkcs8.EncryptOptions{Iterations: 1000}, 2500},
		"scrypt": {&pkcs8.EncryptOptions{Scrypt: &scrypt.Params{N: 1 << 10}}, 5 << 12},
	} {
		one := protectedKey(t, tc.opts)
		files := make([][]byte, 64)
		for i := range files {
			files[i] = one
		}
		r := scanWith(t, zipOf(t, files...), Options{MaxPasswordWork: tc.total})
		opened := 0
		for _, a := range r.Assets {
			if len(a.Algorithms) > 1 { // the key, not only its protection
				opened++
			}
		}
		if len(r.Assets) != 64 || opened != 2 || issues(r, LimitExceeded) != 62 || len(r.Issues) != 62 {
			t.Errorf("%s: %d assets, %d opened, issues %v", name, len(r.Assets), opened, r.Issues)
		}
	}
}

// A file that asks for more than is left does not close the way to a cheaper one.
func TestPasswordWorkRefusedItemLeavesTheRest(t *testing.T) {
	costly := protectedKey(t, &pkcs8.EncryptOptions{Iterations: 100_000})
	cheap := protectedKey(t, &pkcs8.EncryptOptions{Iterations: 1000})
	r := scanWith(t, zipOf(t, costly, cheap), Options{MaxPasswordWork: 5000})
	if len(r.Assets) != 2 || len(r.Issues) != 1 || r.Issues[0].Kind != LimitExceeded || r.Issues[0].Location != "in!00.key" {
		t.Fatal(r.Assets, r.Issues)
	}
}

// A key store that runs out half way is not opened, and says so.
func TestPasswordWorkKeyStore(t *testing.T) {
	data := keyStore(t, &pkcs12.MarshalOptions{Iterations: 1000, MACIterations: 1000})
	for total, keys := range map[int64]int{500: 0, 1500: 0, 2500: 0, 1 << 26: 1} {
		r := scanWith(t, data, Options{MaxPasswordWork: total})
		found := 0
		for _, a := range r.Assets {
			if a.Kind == PrivateKey {
				found++
			}
		}
		if found != keys || issues(r, LimitExceeded) != 1-keys || len(r.Assets) == 0 || r.Assets[0].Kind != KeyStore {
			t.Errorf("total %d: %v %v", total, r.Assets, r.Issues)
		}
	}
}

// The bounds on one item still hold, and are not reported as a wrong password.
func TestPasswordWorkPerItemLimit(t *testing.T) {
	r := scanWith(t, protectedKey(t, &pkcs8.EncryptOptions{Iterations: 2000}), Options{Limits: policy.Limits{MaxPBKDF2Iterations: 1000}})
	if len(r.Assets) != 1 || len(r.Issues) != 1 || r.Issues[0].Kind != LimitExceeded {
		t.Fatal(r.Assets, r.Issues)
	}
}
