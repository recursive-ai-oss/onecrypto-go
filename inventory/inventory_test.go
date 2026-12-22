package inventory_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"recursiveai.org/go/onecrypto/inventory"
)

var at = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

func certificate(t testing.TB, cn string) (certPEM, keyPEM []byte) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: at.AddDate(-1, 0, 0), NotAfter: at.AddDate(1, 0, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})
}

func zipped(t testing.TB, name string, data []byte) []byte {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	w, err := z.Create(name)
	if err == nil {
		_, err = w.Write(data)
	}
	if err != nil || z.Close() != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func targz(t testing.TB, members ...[]byte) []byte {
	var b bytes.Buffer
	g := gzip.NewWriter(&b)
	w := tar.NewWriter(g)
	for i, m := range members {
		if err := w.WriteHeader(&tar.Header{Name: fmt.Sprintf("m%d", i), Mode: 0o600, Size: int64(len(m)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(m); err != nil {
			t.Fatal(err)
		}
	}
	if w.Close() != nil || g.Close() != nil {
		t.Fatal("close")
	}
	return b.Bytes()
}

func scan(t *testing.T, data []byte, opts *inventory.Options) *inventory.Report {
	t.Helper()
	if opts == nil {
		opts = &inventory.Options{}
	}
	opts.Time = at
	r, err := inventory.ScanBytes(context.Background(), "input", data, opts)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func has(r *inventory.Report, kind inventory.IssueKind) bool {
	for _, i := range r.Issues {
		if i.Kind == kind {
			return true
		}
	}
	return false
}

// The mail, archive and compressed forms nest, and each level counts.
func TestContainers(t *testing.T) {
	cert, _ := certificate(t, "inside")
	message := []byte("From: a@example.org\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n" +
		"--b\r\nContent-Type: application/octet-stream; name=\"c.pem\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
		base64.StdEncoding.EncodeToString(cert) + "\r\n--b--\r\n")
	for name, data := range map[string][]byte{
		"input!c.pem":             zipped(t, "c.pem", cert),
		"input!m0":                targz(t, cert),
		"input!mail.eml!c.pem":    zipped(t, "mail.eml", message),
		"input!message-1!c.pem":   append([]byte("From a@example.org Mon Jun  1\n"), message...),
		"input!a.zip!b.zip!c.pem": zipped(t, "a.zip", zipped(t, "b.zip", zipped(t, "c.pem", cert))),
	} {
		r := scan(t, data, nil)
		if len(r.Assets) != 1 || r.Assets[0].Location != name {
			t.Errorf("%s: %+v %+v", name, r.Assets, r.Issues)
		}
	}
}

func TestLimits(t *testing.T) {
	cert, _ := certificate(t, "inside")
	deep := cert
	for range 20 {
		deep = zipped(t, "n.zip", deep)
	}
	zeros := make([]byte, 4<<20)
	for name, c := range map[string]struct {
		data []byte
		o    inventory.Options
	}{
		"depth":    {deep, inventory.Options{}},
		"member":   {zipped(t, "z", zeros), inventory.Options{MaxMember: 1 << 20}},
		"expanded": {zipped(t, "z", zeros), inventory.Options{MaxExpanded: 1 << 20}},
		// Members too large to open still cost what they decompress to.
		"skipped": {targz(t, zeros, zeros, cert), inventory.Options{MaxMember: 1 << 20, MaxExpanded: 5 << 20}},
		"read":    {cert, inventory.Options{MaxRead: 10}},
		"items":   {targz(t, cert, cert, cert), inventory.Options{MaxItems: 2}},
		"members": {targz(t, cert, cert, cert), inventory.Options{MaxMembers: 2}},
		"nested":  {bytes.Repeat([]byte{0x30, 0x80}, 100_000), inventory.Options{}},
	} {
		r := scan(t, c.data, &c.o)
		if !has(r, inventory.LimitExceeded) && !(name == "nested" && len(r.Assets) == 0) {
			t.Errorf("%s: %+v %+v", name, r.Assets, r.Issues)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := inventory.ScanBytes(ctx, "x", cert, nil); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	if _, err := inventory.Scan(context.Background(), nil); err == nil {
		t.Error("no paths")
	}
}

// Names from scanned data must not break the table or the command line.
func TestHostileNames(t *testing.T) {
	cert, key := certificate(t, "a|b\n<img>")
	dir := fstest.MapFS{
		"-x'; touch y; '.pem": {Data: cert},
		"new\nline.pem":       {Data: cert},
		"k.pem":               {Data: key},
	}
	r, err := inventory.ScanFS(context.Background(), dir, &inventory.Options{Time: at})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range r.Findings {
		switch {
		case strings.HasPrefix(f.Location, "-"):
			if want := `onecrypto fix reissue './-x'\''; touch y; '\''.pem' --to ml-dsa-65`; f.Command != want {
				t.Error(f.Command)
			}
		case strings.Contains(f.Location, "\n"):
			if f.Command != "" {
				t.Error("command for a name with a line break")
			}
		}
	}
	var md, js, bom bytes.Buffer
	if err := errors.Join(r.WriteMarkdown(&md), r.WriteJSON(&js), r.WriteCBOM(&bom)); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(md.String(), "new\nline") || strings.Contains(md.String(), "<img>") && !strings.Contains(md.String(), `\<img\>`) {
		t.Error(md.String())
	}
	// No report holds key material.
	block, _ := pem.Decode(key)
	secret := base64.StdEncoding.EncodeToString(block.Bytes[len(block.Bytes)-32:])[:24]
	for _, out := range []string{md.String(), js.String(), bom.String()} {
		if strings.Contains(out, secret) || strings.Contains(out, fmt.Sprintf("%x", block.Bytes[len(block.Bytes)-16:])) {
			t.Error("a report holds key material")
		}
	}
}

func TestPipesAndLinks(t *testing.T) {
	cert, _ := certificate(t, "linked")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "c.pem"), cert, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".", filepath.Join(dir, "loop")); err != nil {
		t.Skip("no symbolic links:", err)
	}
	for _, follow := range []bool{false, true} {
		r, err := inventory.Scan(context.Background(), &inventory.Options{Time: at, FollowSymlinks: follow}, dir)
		if err != nil || len(r.Assets) != 1 {
			t.Fatal(follow, err, r.Assets)
		}
	}
}

func FuzzScanBytes(f *testing.F) {
	cert, key := certificate(f, "seed")
	block, _ := pem.Decode(cert)
	for _, s := range [][]byte{cert, key, block.Bytes, zipped(f, "c.pem", cert), targz(f, cert),
		[]byte("MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b\n\n--b\n\nx\n--b--\n"),
		[]byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA== c\n"), []byte("%PDF-1.7 /ByteRange /Contents <3000>"),
		{0xc1, 0x03, 0x03, 0x00, 0x00}, []byte("-----BEGIN PGP MESSAGE-----\n\nxA==\n-----END PGP MESSAGE-----\n")} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := inventory.ScanBytes(context.Background(), "input", data,
			&inventory.Options{Time: at, MaxExpanded: 1 << 20, MaxItems: 1000, Password: []byte("p"), MaxUnlocks: 1})
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(r.WriteMarkdown(io.Discard), r.WriteJSON(io.Discard), r.WriteCBOM(io.Discard)); err != nil {
			t.Fatal(err)
		}
	})
}
