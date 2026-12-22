package age

import (
	"crypto/ed25519"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/internal/errs"
)

// Under GODEBUG=fips140=only HKDF refuses the empty secret of the SSH tweak,
// which has to be an error and not a panic.
func TestFIPSOnlyNoPanic(t *testing.T) {
	if os.Getenv("AGE_FIPS_CHILD") == "" {
		c := exec.Command(os.Args[0], "-test.run=^TestFIPSOnlyNoPanic$")
		c.Env = append(os.Environ(), "AGE_FIPS_CHILD=1", "GODEBUG=fips140=only")
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	if _, err := edTweak([]byte("blob")); !errors.Is(err, errs.ErrPolicy) {
		t.Errorf("tweak: %v", err)
	}
	// The whole exchange is refused too, wherever the first refusal comes.
	id, err := NewSSHIdentity(ed25519.NewKeyFromSeed([]byte(strings.Repeat("k", 32))))
	if err == nil {
		_, err = id.Recipient().Wrap(make([]byte, FileKeySize))
	}
	if err == nil {
		t.Error("SSH Ed25519 works in FIPS only mode")
	}
}
