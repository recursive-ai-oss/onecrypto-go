package cms

import (
	"testing"

	"recursiveai.org/go/onecrypto/der"
)

// FuzzRevocationChoice reads the revocation information a message carries.
func FuzzRevocationChoice(f *testing.F) {
	var b der.Builder
	b.Constructed(der.ClassContext, 1, func(b *der.Builder) {
		b.OID(oidRevocationOCSP)
		b.Sequence(func(b *der.Builder) { b.Primitive(der.ClassUniversal, 10, []byte{0}) })
	})
	seed, err := b.Bytes()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte{0x30, 0x00})
	v := newVerifier(nil)
	f.Fuzz(func(t *testing.T, raw []byte) {
		if crl, response := revocationChoice(raw, v.limits); crl != nil && response != nil {
			t.Fatal("one choice read as two")
		}
	})
}
