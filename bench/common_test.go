package bench

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"sync"
	"testing"
	"time"
)

// ours is the name every row gives our side. The comparison program divides the
// other sides' times by it.
const ours = "ours"

// side is one implementation of a row.
type side struct {
	name string
	op   func() error
}

// versus runs each side as the sub-benchmark name/side.
func versus(b *testing.B, name string, size int, sides ...side) {
	for _, s := range sides {
		b.Run(name+"/"+s.name, func(b *testing.B) {
			if size > 0 {
				b.SetBytes(int64(size))
			}
			b.ReportAllocs()
			for b.Loop() {
				if err := s.op(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

// data returns n bytes that do not compress to nothing and are the same every
// time.
func data(n int) []byte {
	b := make([]byte, n)
	var x uint64 = 0x9e3779b97f4a7c15
	for i := range b {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		b[i] = byte(x)
	}
	return b
}

func same(t *testing.T, what string, got, want []byte) {
	t.Helper()
	if !bytes.Equal(got, want) {
		t.Fatalf("%s: the two sides differ (%d and %d bytes)", what, len(got), len(want))
	}
}

func ok(t *testing.T, what string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}

func sizeName(n int) string {
	switch {
	case n >= 1<<30:
		return itoa(n>>30) + "GiB"
	case n >= 1<<20:
		return itoa(n>>20) + "MiB"
	case n >= 1<<10 && n%(1<<10) == 0:
		return itoa(n>>10) + "KiB"
	}
	return itoa(n) + "B"
}

func itoa(n int) string { return big.NewInt(int64(n)).String() }

// identity is a key and its certificate.
type identity struct {
	key  crypto.Signer
	cert *x509.Certificate
}

// issue makes a certificate for key. A nil parent gives a self-signed one.
func issue(cn string, key crypto.Signer, parent *identity, ca bool, usage x509.KeyUsage, eku ...x509.ExtKeyUsage) identity {
	tmpl := &x509.Certificate{
		SerialNumber:          must(rand.Int(rand.Reader, big.NewInt(1<<62))),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"Example"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              usage,
		ExtKeyUsage:           eku,
		BasicConstraintsValid: true,
		IsCA:                  ca,
	}
	signer, issuer := key, tmpl
	if parent != nil {
		signer, issuer = parent.key, parent.cert
	}
	der := must(x509.CreateCertificate(rand.Reader, tmpl, issuer, key.Public(), signer))
	return identity{key, must(x509.ParseCertificate(der))}
}

var rsaKey = sync.OnceValue(func() *rsa.PrivateKey { return must(rsa.GenerateKey(rand.Reader, 2048)) })

func ecKey() *ecdsa.PrivateKey { return must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)) }

// signers are one self-signed certificate per key type.
var rsaID = sync.OnceValue(func() identity {
	return issue("RSA signer", rsaKey(), nil, false, x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment)
})

var ecID = sync.OnceValue(func() identity {
	return issue("ECDSA signer", ecKey(), nil, false, x509.KeyUsageDigitalSignature)
})

// repeat is an endless stream of one block, so that large inputs need no large
// buffer on the input side.
type repeat struct {
	block []byte
	off   int
}

func (r *repeat) Read(p []byte) (int, error) {
	n := copy(p, r.block[r.off:])
	r.off = (r.off + n) % len(r.block)
	return n, nil
}

var largeBlock = sync.OnceValue(func() []byte { return data(1 << 20) })

func stream(n int) io.Reader { return io.LimitReader(&repeat{block: largeBlock()}, int64(n)) }
