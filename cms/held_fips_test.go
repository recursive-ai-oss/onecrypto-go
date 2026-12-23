package cms_test

import (
	"os"
	"os/exec"
	"testing"

	"recursiveai.org/go/onecrypto/policy"
)

// FIPS mode does not read RSA PKCS #1 v1.5 key transport.
func TestFIPSModeRefusesPKCS1v15(t *testing.T) {
	fips := policy.Standard()
	fips.FIPS = true
	if os.Getenv("CMS_FIPS_CHILD") != "" {
		refusesPKCS1v15(t, "FIPS", fips)
		return
	}
	// The mode cannot be turned on after the program has started.
	child := exec.Command(os.Args[0], "-test.run=^TestFIPSModeRefusesPKCS1v15$")
	child.Env = append(os.Environ(), "CMS_FIPS_CHILD=1", "GODEBUG=fips140=on")
	if out, err := child.CombinedOutput(); err != nil {
		t.Errorf("%v\n%s", err, out)
	}
}
