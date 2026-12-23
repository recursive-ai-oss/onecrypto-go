package bench

import (
	"errors"
	"testing"

	cx448 "github.com/cloudflare/circl/dh/x448"
	ced448 "github.com/cloudflare/circl/sign/ed448"

	"recursiveai.org/go/onecrypto/ed448"
	"recursiveai.org/go/onecrypto/x448"
)

var errRejected = errors.New("signature or result rejected")

func TestEd448(t *testing.T) {
	seed, msg := data(ed448.SeedSize), data(1024)
	mine, theirs := ed448.NewKeyFromSeed(seed), ced448.NewKeyFromSeed(seed)
	same(t, "private key", mine, theirs)
	sig := ed448.Sign(mine, msg)
	same(t, "signature", sig, ced448.Sign(theirs, msg, ""))
	pub := mine[ed448.SeedSize:]
	if !ed448.Verify(ed448.PublicKey(pub), msg, sig) || !ced448.Verify(ced448.PublicKey(pub), msg, sig, "") {
		t.Fatal("signature rejected")
	}
}

func BenchmarkEd448(b *testing.B) {
	seed := data(ed448.SeedSize)
	mine, theirs := ed448.NewKeyFromSeed(seed), ced448.NewKeyFromSeed(seed)
	pub := mine[ed448.SeedSize:]
	versus(b, "newkey", 0,
		side{ours, func() error { ed448.NewKeyFromSeed(seed); return nil }},
		side{"circl", func() error { ced448.NewKeyFromSeed(seed); return nil }},
	)
	for _, n := range []int{64, 64 << 10} {
		msg := data(n)
		sig := ed448.Sign(mine, msg)
		versus(b, "sign-"+sizeName(n), n,
			side{ours, func() error { ed448.Sign(mine, msg); return nil }},
			side{"circl", func() error { ced448.Sign(theirs, msg, ""); return nil }},
		)
		versus(b, "verify-"+sizeName(n), n,
			side{ours, func() error { return accepted(ed448.Verify(ed448.PublicKey(pub), msg, sig)) }},
			side{"circl", func() error { return accepted(ced448.Verify(ced448.PublicKey(pub), msg, sig, "")) }},
		)
	}
}

func accepted(ok bool) error {
	if !ok {
		return errRejected
	}
	return nil
}

func x448Keys() (mine *x448.PrivateKey, peer *x448.PublicKey, secret, public cx448.Key) {
	var peerSecret cx448.Key
	copy(secret[:], data(56))
	copy(peerSecret[:], data(112)[56:])
	cx448.KeyGen(&public, &peerSecret)
	return must(x448.NewPrivateKey(secret[:])), must(x448.NewPublicKey(public[:])), secret, public
}

func TestX448(t *testing.T) {
	mine, peer, secret, public := x448Keys()
	var own, shared cx448.Key
	cx448.KeyGen(&own, &secret)
	same(t, "public key", mine.PublicKey().Bytes(), own[:])
	got, err := mine.ECDH(peer)
	ok(t, "ECDH", err)
	if !cx448.Shared(&shared, &secret, &public) {
		t.Fatal("circl rejected the peer key")
	}
	same(t, "shared secret", got, shared[:])
}

// Ours derives the public key when a private key is made, so newkey is the
// counterpart of circl's KeyGen.
func BenchmarkX448(b *testing.B) {
	mine, peer, secret, public := x448Keys()
	versus(b, "newkey", 0,
		side{ours, func() error { _, err := x448.NewPrivateKey(secret[:]); return err }},
		side{"circl", func() error { var k cx448.Key; cx448.KeyGen(&k, &secret); return nil }},
	)
	versus(b, "ecdh", 0,
		side{ours, func() error { _, err := mine.ECDH(peer); return err }},
		side{"circl", func() error { var k cx448.Key; return accepted(cx448.Shared(&k, &secret, &public)) }},
	)
}
