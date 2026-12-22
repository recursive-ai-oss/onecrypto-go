package inventory_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/inventory"
)

func ExampleReport_AddTLSEndpoint() {
	report := &inventory.Report{Time: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	report.AddTLSEndpoint(inventory.TLSEndpoint{Address: "old.example:443", Protocol: "TLS 1.3", Preferred: "x25519"})
	report.AddTLSEndpoint(inventory.TLSEndpoint{Address: "new.example:443", Protocol: "TLS 1.3",
		Groups: []string{"X25519MLKEM768"}, Preferred: "X25519MLKEM768"})
	for _, f := range report.Findings {
		fmt.Println(f.Location, f.Verb, f.Reason)
	}
	// Output:
	// tls://old.example:443 reconfigure harvest-now-decrypt-later
}

func ExampleReadFindings() {
	findings, err := inventory.ReadFindings(strings.NewReader(`{"findings": [
		{"location": "web.pem", "severity": "low", "reason": "quantum-vulnerable", "verb": "reissue"}]}`))
	fmt.Println(findings[0].Verb, findings[0].Location, findings[0].Severity, err)
	// Output: reissue web.pem low <nil>
}

func ExampleReport_AddSystemRoots() {
	report := &inventory.Report{Time: time.Now()}
	if err := report.AddSystemRoots(context.Background()); errors.Is(err, onecrypto.ErrUnsupported) {
		fmt.Println("this system keeps its roots elsewhere")
	}
	for _, a := range report.Assets {
		_ = a.Name // the subject of a trusted root
	}
}

func TestAddSystemRoots(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no files of roots")
	}
	cert, _ := certificate(t, "only-root")
	dir := t.TempDir()
	file := filepath.Join(dir, "roots.pem")
	if err := os.WriteFile(file, append(slices.Clone(cert), cert...), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", file)
	t.Setenv("SSL_CERT_DIR", t.TempDir())
	report := &inventory.Report{Time: time.Now()}
	if err := report.AddSystemRoots(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(report.Assets) != 1 || !strings.Contains(report.Assets[0].Name, "only-root") ||
		!strings.HasPrefix(report.Assets[0].Location, "os-store!") {
		t.Fatalf("%+v", report.Assets)
	}
	for _, f := range report.Findings {
		if f.Command != "" {
			t.Errorf("a root of the system has the command %q", f.Command)
		}
	}
}

func TestReadFindingsRefuses(t *testing.T) {
	for _, text := range []string{"", "{}", "[]", `{"findings":[{}]}`,
		`{"findings":[{"location":"a","severity":"dire","verb":"reissue"}]}`,
		`{"findings":[{"location":"a","severity":"low","verb":"delete"}]}`} {
		if _, err := inventory.ReadFindings(strings.NewReader(text)); !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("%q: %v", text, err)
		}
	}
}

func FuzzReadFindings(f *testing.F) {
	f.Add([]byte(`{"findings":[{"location":"a","severity":"low","verb":"reissue"}]}`))
	f.Add([]byte(`{"findings":[]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		findings, err := inventory.ReadFindings(bytes.NewReader(data))
		if err != nil {
			return
		}
		var written bytes.Buffer
		if err := (&inventory.Report{Findings: findings}).WriteJSON(&written); err != nil {
			t.Fatal(err)
		}
		if _, err := inventory.ReadFindings(&written); err != nil {
			t.Fatal(err)
		}
	})
}
