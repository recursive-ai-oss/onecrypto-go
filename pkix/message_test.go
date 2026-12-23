package pkix_test

import (
	"errors"
	"os"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/pkix"
)

// A message cannot be completed as a certificate request.
func TestPrepareMessage(t *testing.T) {
	ca, err := pkix.NewCA("Example Root")
	if err != nil {
		t.Fatal(err)
	}
	p, err := pkix.PrepareMessage([]byte{0x30, 0x03, 0x02, 0x01, 0x01}, ca.Certificate.PublicKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.CompleteRequest(nil); !errors.Is(err, onecrypto.ErrFormat) {
		t.Errorf("completed as a request: %v", err)
	}
	if _, err := p.CompleteMessage([]byte{1}); err == nil {
		t.Error("a wrong signature was accepted")
	}
	if _, err := pkix.PrepareMessage([]byte{2, 1, 1}, ca.Certificate.PublicKey, nil); !errors.Is(err, onecrypto.ErrFormat) {
		t.Errorf("an INTEGER was prepared: %v", err)
	}
}

// The example certificate of RFC 9881 verifies under its own key, and not
// with any part changed.
func TestMLDSACertificate(t *testing.T) {
	raw, err := os.ReadFile("testdata/rfc9881-ml-dsa-44.der")
	if err != nil {
		t.Fatal(err)
	}
	c, err := pkix.ParseCertificate(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.VerifySignature(c.PublicKey, nil); err != nil {
		t.Fatal(err)
	}
	for _, at := range []int{20, len(c.RawTBS) / 2, len(raw) - 1} {
		changed := append([]byte(nil), raw...)
		changed[at] ^= 1
		x, err := pkix.ParseCertificate(changed, nil)
		if err != nil {
			continue
		}
		if _, err := x.VerifySignature(x.PublicKey, nil); err == nil {
			t.Errorf("octet %d changed and the signature still verifies", at)
		}
	}
}
