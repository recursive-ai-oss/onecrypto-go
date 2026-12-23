package cms_test

import (
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"testing"
)

// openSSLOnPath is the openssl command, if any, and what it says it is.
var openSSLOnPath = sync.OnceValues(func() (path, version string) {
	path, err := exec.LookPath("openssl")
	if err != nil {
		return "", "no openssl command"
	}
	out, err := exec.Command(path, "version").Output()
	if err != nil {
		return "", fmt.Sprint("openssl version: ", err)
	}
	return path, strings.TrimSpace(string(out))
})

// opensslNeeding returns the openssl command if it is OpenSSL, not another
// program of that name such as LibreSSL, of at least version major.minor.
// Otherwise it logs that a check is left out and why, and returns "": the rest
// of the test still runs.
func opensslNeeding(t *testing.T, major, minor int) string {
	t.Helper()
	path, version := openSSLOnPath()
	var a, b int
	if _, err := fmt.Sscanf(version, "OpenSSL %d.%d", &a, &b); err != nil || a < major || a == major && b < minor {
		t.Logf("check left out: it needs OpenSSL %d.%d or newer, found %s", major, minor, version)
		return ""
	}
	return path
}
