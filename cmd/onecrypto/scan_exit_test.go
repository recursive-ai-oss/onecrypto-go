package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// With -fail-on, what could not be read does not pass.
func TestScanUnreadFailsTheGate(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "server.pem"), []byte("-----BEGIN CERTIFICATE-----\nnot base64\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args []string
		want int
	}{{[]string{dir}, exitOK}, {[]string{"-fail-on", "high", dir}, exitUsage}} {
		var out, errs bytes.Buffer
		env := &environment{stdin: strings.NewReader(""), stdout: &out, stderr: &errs,
			getenv: func(string) (string, bool) { return "", false }}
		if got := run(context.Background(), env, "scan", c.args); got != c.want {
			t.Errorf("%v: exit %d, want %d: %s%s", c.args, got, c.want, &out, &errs)
		}
		if said := errs.Len() > 0; said != (c.want != exitOK) {
			t.Errorf("%v: standard error: %q", c.args, errs.String())
		}
		if !strings.Contains(out.String(), "not read") {
			t.Error("the item is not listed:", out.String())
		}
	}
}

func TestVersion(t *testing.T) {
	var out bytes.Buffer
	env := &environment{stdout: &out, stderr: &out}
	if run(context.Background(), env, "version", nil) != exitOK || !strings.HasPrefix(out.String(), "onecrypto ") {
		t.Fatal(out.String())
	}
}
