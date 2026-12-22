package main

import (
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

// A DER file of certificates to trust never yields a block found inside it.
func TestCertificatesNoPEMInsideBinary(t *testing.T) {
	dir := t.TempDir()
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{0x30, 0}})
	name := filepath.Join(dir, "anchor.cer")
	if err := os.WriteFile(name, append([]byte{0x30, 0x03, 0x02, 0x01, 0x00, '\n'}, block...), 0o600); err != nil {
		t.Fatal(err)
	}
	env := &environment{}
	_, err := env.certificates(name)
	if err == nil || err.Error() != name+" holds no certificate" {
		t.Fatal(err)
	}
}
