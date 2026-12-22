//go:build unix

package inventory

import (
	"os"
	"syscall"
	"testing"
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
