package chacha20poly1305

import "testing"

// With room for the output, neither direction allocates.
func TestNoAllocation(t *testing.T) {
	a, err := New(make([]byte, KeySize))
	if err != nil {
		t.Fatal(err)
	}
	nonce, ad, plaintext := make([]byte, NonceSize), make([]byte, 16), make([]byte, 64)
	sealed := a.Seal(nil, nonce, plaintext, ad)
	out := make([]byte, 0, len(sealed))
	if n := testing.AllocsPerRun(100, func() {
		a.Seal(out, nonce, plaintext, ad)
		if _, err := a.Open(out, nonce, sealed, ad); err != nil {
			t.Fatal(err)
		}
	}); n > 0 {
		t.Errorf("%v allocations", n)
	}
}
