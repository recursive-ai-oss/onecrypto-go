package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func authority(t *testing.T, name string) (cert, key []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
}

func TestScanThenFix(t *testing.T) {
	s := shell{t, t.TempDir()}
	cert, key := authority(t, "Test CA")
	s.file("ca.pem", cert)
	s.file("ca.key", key)

	if out := s.run(0, nil, "scan", "ca.pem"); !bytes.Contains(out, []byte("quantum-vulnerable")) {
		t.Fatalf("summary: %s", out)
	}
	s.run(exitFound, nil, "scan", "ca.pem", "-fail-on", "low")
	s.run(exitUsage, nil, "scan")
	s.run(exitUsage, nil, "scan", "absent")
	s.run(exitUsage, nil, "scan", "-no-such-flag", "ca.pem")

	s.file("scan.json", s.run(0, nil, "scan", "-json", "ca.pem", "-cbom", "cbom.json"))
	s.run(exitUsage, nil, "scan", "ca.pem", "-cbom", "cbom.json")
	if err := os.Chmod(filepath.Join(s.dir, "cbom.json"), 0o640); err != nil {
		t.Fatal(err)
	}
	s.run(0, nil, "scan", "ca.pem", "-cbom", "cbom.json", "-overwrite")
	if info, err := os.Stat(filepath.Join(s.dir, "cbom.json")); err != nil {
		t.Fatal(err)
	} else if runtime.GOOS != "windows" && info.Mode().Perm() != 0o640 {
		t.Errorf("a replaced file has mode %v", info.Mode().Perm())
	}

	// Flags may follow the operands, as the commands a scan prints have them.
	new := filepath.Join(s.dir, "ca.pq.pem")
	s.run(exitFound, nil, "fix", "reissue", "ca.pem", "--to", "ml-dsa-65")
	s.run(0, nil, "fix", "reissue", "ca.pem", "--to", "ml-dsa-65", "--unencrypted-key")
	if _, err := os.Stat(new); err == nil {
		t.Fatal("a dry run wrote a file")
	}
	// Nothing shows how the old key was kept, so a new one in the clear takes
	// the caller's word.
	s.run(exitFound, nil, "fix", "reissue", "ca.pem", "-apply")
	s.run(exitFound, nil, "fix", "-from", "scan.json")
	s.run(0, nil, "fix", "-from", "scan.json", "-unencrypted-key")
	s.run(exitUsage, nil, "fix", "reissue", "ca.pem", "-tsa-ca", "ca.pem")
	s.run(0, nil, "fix", "reissue", "ca.pem", "-apply", "-unencrypted-key")
	if _, err := os.Stat(new); err != nil {
		t.Fatal(err)
	}
	s.run(exitFound, nil, "fix", "reissue", "ca.pem", "-apply", "-unencrypted-key")
	s.run(exitUsage, nil, "fix", "replace", "ca.pem")
	s.run(exitUsage, nil, "fix", "-from", "ca.pem")
	s.file("empty", []byte("\n"))
	s.run(exitUsage, nil, "fix", "reissue", "ca.key", "-new-passphrase-file", "empty")
}

func TestPGPAuthenticate(t *testing.T) {
	s := shell{t, t.TempDir()}
	key := s.run(0, nil, "sop", "generate-key", "ada <ada@example.org>")
	cert := s.run(0, key, "sop", "extract-cert")
	s.file("ada.cert", cert)
	root := strings.Repeat("00", 20)
	out := s.run(exitFound, nil, "pgp", "authenticate", "-root", root, "ada.cert")
	if !bytes.Contains(out, []byte(`"ada <ada@example.org>": not authenticated`)) {
		t.Fatalf("%s", out)
	}
	s.run(exitUsage, nil, "pgp", "authenticate", "ada.cert")
	s.run(exitUsage, nil, "pgp", "authenticate", "-root", "abc", "ada.cert")
	s.file("damaged", cert[:len(cert)/2])
	s.run(exitUsage, nil, "pgp", "authenticate", "-root", root, "damaged")
}

func TestPrintedText(t *testing.T) {
	if got := visible("a\x1b[2J\nb\u202e"); got != `a\x1b[2J\nb\u202e` {
		t.Errorf("visible: %q", got)
	}
	var out, errs bytes.Buffer
	env := &environment{stdout: &out, stderr: &errs, dir: t.TempDir()}
	if run(context.Background(), env, "onecrypto", []string{"scan", "-help"}) != 0 || !strings.Contains(out.String(), "-fail-on") {
		t.Errorf("help: %q %q", out.String(), errs.String())
	}
}
