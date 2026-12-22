//go:build unix

package inventory

import (
	"os"
	"syscall"
	"testing"

	"recursiveai.org/go/onecrypto/cms"
)

// A private key is for its owner to read and write, whatever the umask says.
func TestPrivateKeyMode(t *testing.T) {
	for _, mask := range []int{0, 0o022, 0o277, 0o777} {
		dir := t.TempDir()
		q := Request{Verb: Reissue, Path: put(t, dir, "k.pem", keyPEM(t, newECDSA(t), "")), Target: "ml-dsa-44"}
		previous := syscall.Umask(mask)
		r := fix(t, q)
		syscall.Umask(previous)
		info, err := os.Stat(r.Files[0])
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("umask %o: mode %o", mask, info.Mode().Perm())
		}
	}
}

// What takes the place of the input is no more widely readable than it: an
// attached signature holds the content in the clear.
func TestReSignKeepsMode(t *testing.T) {
	dir := t.TempDir()
	old := issue(t, "old", nil, false)
	signed, err := cms.SignBytes([]byte("secret"), []cms.Signer{signer(t, old)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	q := Request{Verb: ReSign, Path: put(t, dir, "s.p7m", signed), VerifyCertificates: []string{put(t, dir, "old.pem", old.cert.PEM())},
		SignerCertificate: put(t, dir, "new.pem", old.cert.PEM()), SignerKey: put(t, dir, "new.key", keyPEM(t, old.key, ""))}
	previous := syscall.Umask(0o022)
	defer syscall.Umask(previous)
	info, err := os.Stat(fix(t, q).Files[0])
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode %o", info.Mode().Perm())
	}
}
