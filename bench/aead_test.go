package bench

import (
	"crypto/aes"
	"crypto/cipher"
	"testing"

	pmeax "github.com/ProtonMail/go-crypto/eax"
	pmocb "github.com/ProtonMail/go-crypto/ocb"
	aeadcamellia "github.com/aead/camellia"
	dgcamellia "github.com/dgryski/go-camellia"
	xchacha "golang.org/x/crypto/chacha20poly1305"

	"recursiveai.org/go/onecrypto/camellia"
	"recursiveai.org/go/onecrypto/chacha20poly1305"
	"recursiveai.org/go/onecrypto/eax"
	"recursiveai.org/go/onecrypto/ocb"
)

var aeadSizes = []int{64, 1350, 8 << 10, 1 << 20}

type aeadRow struct {
	name   string
	theirs string
	pair   func() (mine, other cipher.AEAD)
}

func aeadRows() []aeadRow {
	key32 := data(32)
	block := must(aes.NewCipher(data(16)))
	return []aeadRow{
		{"ChaCha20Poly1305", "xcrypto", func() (cipher.AEAD, cipher.AEAD) {
			return must(chacha20poly1305.New(key32)), must(xchacha.New(key32))
		}},
		{"OCB", "protonmail", func() (cipher.AEAD, cipher.AEAD) {
			mine := must(ocb.New(block))
			return mine, must(pmocb.NewOCBWithNonceAndTagSize(block, mine.NonceSize(), mine.Overhead()))
		}},
		{"EAX", "protonmail", func() (cipher.AEAD, cipher.AEAD) {
			mine := must(eax.New(block))
			return mine, must(pmeax.NewEAXWithNonceAndTagSize(block, mine.NonceSize(), mine.Overhead()))
		}},
	}
}

func TestAEAD(t *testing.T) {
	for _, r := range aeadRows() {
		mine, other := r.pair()
		if mine.NonceSize() != other.NonceSize() || mine.Overhead() != other.Overhead() {
			t.Fatalf("%s: nonce or tag sizes differ", r.name)
		}
		nonce, ad := data(mine.NonceSize()), data(16)
		for _, n := range aeadSizes {
			sealed := mine.Seal(nil, nonce, data(n), ad)
			same(t, r.name, sealed, other.Seal(nil, nonce, data(n), ad))
			plain, err := other.Open(nil, nonce, sealed, ad)
			ok(t, r.name, err)
			same(t, r.name, plain, data(n))
		}
	}
}

func benchAEAD(b *testing.B, index int) {
	r := aeadRows()[index]
	mine, other := r.pair()
	nonce, ad := data(mine.NonceSize()), data(16)
	for _, n := range aeadSizes {
		plain := data(n)
		sealed := mine.Seal(nil, nonce, plain, ad)
		out := make([]byte, 0, len(sealed))
		seal := func(a cipher.AEAD) func() error {
			return func() error { a.Seal(out, nonce, plain, ad); return nil }
		}
		open := func(a cipher.AEAD) func() error {
			return func() error { _, err := a.Open(out, nonce, sealed, ad); return err }
		}
		versus(b, "seal-"+sizeName(n), n, side{ours, seal(mine)}, side{r.theirs, seal(other)})
		versus(b, "open-"+sizeName(n), n, side{ours, open(mine)}, side{r.theirs, open(other)})
	}
}

func BenchmarkChaCha20Poly1305(b *testing.B) { benchAEAD(b, 0) }
func BenchmarkOCB(b *testing.B)              { benchAEAD(b, 1) }
func BenchmarkEAX(b *testing.B)              { benchAEAD(b, 2) }

// Two Camellia libraries are compared: neither documents itself as the faster.
func camellias(key []byte) []cipher.Block {
	return []cipher.Block{
		must(camellia.NewCipher(key)),
		must(aeadcamellia.NewCipher(key)),
		must(dgcamellia.New(key)),
	}
}

var camelliaNames = []string{ours, "aead", "dgryski"}

func TestCamellia(t *testing.T) {
	for _, keyLen := range []int{16, 32} {
		var want []byte
		for i, block := range camellias(data(keyLen)) {
			out := make([]byte, 1024)
			cipher.NewCTR(block, data(16)).XORKeyStream(out, data(1024))
			if i == 0 {
				want = out
			}
			same(t, camelliaNames[i], out, want)
		}
	}
}

// Ours computes its S-boxes so that no memory address depends on the key or the
// data; table lookups, which the others are free to use, are faster and leak
// through the cache. The row is therefore not like for like.
func BenchmarkCamellia(b *testing.B) {
	for _, keyLen := range []int{16, 32} {
		key := data(keyLen)
		var ctr []side
		for i, block := range camellias(key) {
			out, in, iv := make([]byte, 8<<10), data(8<<10), data(16)
			ctr = append(ctr, side{camelliaNames[i], func() error {
				cipher.NewCTR(block, iv).XORKeyStream(out, in)
				return nil
			}})
		}
		versus(b, "ctr-"+itoa(keyLen*8)+"-8KiB", 8<<10, ctr...)
		versus(b, "newkey-"+itoa(keyLen*8), 0,
			side{ours, func() error { _, err := camellia.NewCipher(key); return err }},
			side{"aead", func() error { _, err := aeadcamellia.NewCipher(key); return err }},
			side{"dgryski", func() error { _, err := dgcamellia.New(key); return err }},
		)
	}
}
