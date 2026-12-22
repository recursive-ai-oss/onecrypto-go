package onecrypto_test

import (
	"encoding/pem"
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto"
)

// A BEGIN line inside binary data is not a block of the file.
func TestLoadNoPEMInsideBinary(t *testing.T) {
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixture(t, "pkcs12/testdata/leaf.der")})
	if _, err := onecrypto.Load(append([]byte("A comment.\n"), block...), nil); err != nil {
		t.Fatal(err)
	}
	got, err := onecrypto.Load(append([]byte{0xc2, 0x01, 0x00, '\n'}, block...), nil)
	if got != nil || !errors.Is(err, onecrypto.ErrFormat) {
		t.Fatal(got, err)
	}
}
