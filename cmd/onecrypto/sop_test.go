package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

// shell runs the command line in one directory.
type shell struct {
	t   *testing.T
	dir string
}

func (s shell) run(want int, stdin []byte, args ...string) []byte {
	s.t.Helper()
	var out, errs bytes.Buffer
	env := &environment{stdin: bytes.NewReader(stdin), stdout: &out, stderr: &errs, dir: s.dir,
		getenv: func(string) (string, bool) { return "", false }}
	if got := run(context.Background(), env, "onecrypto", args); got != want {
		s.t.Fatalf("%v: exit %d, want %d: %s", args, got, want, errs.String())
	}
	return out.Bytes()
}

func (s shell) file(name string, data []byte) {
	s.t.Helper()
	if err := os.WriteFile(filepath.Join(s.dir, name), data, 0o600); err != nil {
		s.t.Fatal(err)
	}
}

func TestSOPRoundTrip(t *testing.T) {
	s := shell{t, t.TempDir()}
	for _, name := range []string{"alice", "bob"} {
		key := s.run(0, nil, "sop", "generate-key", name+" <"+name+"@example.org>")
		s.file(name+".key", key)
		s.file(name+".cert", s.run(0, key, "sop", "extract-cert"))
	}
	text := []byte("first line\r\nsecond line\r\n")
	s.file("signature", s.run(0, text, "sop", "sign", "--micalg-out=micalg", "alice.key"))
	s.run(0, text, "sopv", "verify", "signature", "alice.cert")
	s.run(exitNoSignature, text, "sopv", "verify", "signature", "bob.cert")
	s.run(exitNoSignature, append([]byte("x"), text...), "sopv", "verify", "signature", "alice.cert")
	s.run(exitExpectedText, []byte("bare\n"), "sop", "sign", "--micalg-out=other", "alice.key")

	sealed := s.run(0, text, "sop", "encrypt", "--no-armor", "--sign-with=bob.key", "alice.cert")
	if got := s.run(0, sealed, "sop", "decrypt", "alice.key"); !bytes.Equal(got, text) {
		t.Fatalf("decrypted %q", got)
	}
	altered := bytes.Clone(sealed)
	altered[len(altered)-1] ^= 1
	var out, errs bytes.Buffer
	env := &environment{stdin: bytes.NewReader(altered), stdout: &out, stderr: &errs, dir: s.dir,
		getenv: func(string) (string, bool) { return "", false }}
	if code := run(context.Background(), env, "onecrypto", []string{"sop", "decrypt", "alice.key"}); code == 0 || out.Len() != 0 {
		t.Fatalf("altered message: exit %d, %d bytes written", code, out.Len())
	}
}

func TestSOPCertifyWithLockedKey(t *testing.T) {
	s := shell{t, t.TempDir()}
	s.file("password", []byte("correct horse"))
	locked := s.run(0, nil, "sop", "generate-key", "--with-key-password=password", "ca <ca@example.org>")
	s.file("ca.key", locked)
	other := s.run(0, s.run(0, nil, "sop", "generate-key", "bob <bob@example.org>"), "sop", "extract-cert")
	// The lock is reported even though the user ID is not there either.
	s.run(exitKeyProtected, other, "sop", "certify-userid", "--userid=alice <alice@example.org>", "ca.key")
	s.run(exitNoUserID, other, "sop", "certify-userid", "--userid=alice <alice@example.org>",
		"--with-key-password=password", "ca.key")
	s.run(0, other, "sop", "certify-userid", "--userid=bob <bob@example.org>", "--with-key-password=password", "ca.key")
}

func TestSOPPostQuantumProfile(t *testing.T) {
	s := shell{t, t.TempDir()}
	key := s.run(0, nil, "sop", "generate-key", "--profile=rfc9980", "ada <ada@example.org>")
	s.file("ada.key", key)
	s.file("ada.cert", s.run(0, key, "sop", "extract-cert"))
	text := []byte("text\r\n")
	s.file("signature", s.run(0, text, "sop", "sign", "ada.key"))
	s.run(0, text, "sopv", "verify", "signature", "ada.cert")
	sealed := s.run(0, text, "sop", "encrypt", "ada.cert")
	if got := s.run(0, sealed, "sop", "decrypt", "ada.key"); !bytes.Equal(got, text) {
		t.Fatalf("decrypted %q", got)
	}
}
