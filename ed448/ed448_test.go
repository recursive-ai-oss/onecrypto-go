package ed448_test

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"slices"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/ed448"
)

var _ crypto.Signer = ed448.PrivateKey(nil)

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func load(t testing.TB, name string, v any) {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err == nil {
		err = json.Unmarshal(data, v)
	}
	if err != nil {
		t.Fatal(err)
	}
}

type vector struct{ Name, Algorithm, SecretKey, PublicKey, Message, Context, Signature string }

func vectors(t testing.TB) []vector {
	var v []vector
	load(t, "rfc8032.json", &v)
	return v
}

func TestRFC8032(t *testing.T) {
	for _, v := range vectors(t) {
		priv := ed448.NewKeyFromSeed(unhex(t, v.SecretKey))
		pub := ed448.PublicKey(unhex(t, v.PublicKey))
		if !pub.Equal(priv.Public()) {
			t.Fatalf("%s: public key", v.Name)
		}
		message := unhex(t, v.Message)
		opts := &ed448.Options{Context: string(unhex(t, v.Context))}
		if v.Algorithm == "Ed448ph" {
			opts.Prehashed = true
			message = sha3.SumSHAKE256(message, ed448.PreHashSize)
		}
		signature, err := priv.Sign(nil, message, opts)
		if err != nil || !bytes.Equal(signature, unhex(t, v.Signature)) {
			t.Fatalf("%s: signature %v", v.Name, err)
		}
		if err := ed448.VerifyWithOptions(pub, message, signature, opts); err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		if !opts.Prehashed && opts.Context == "" {
			if !bytes.Equal(ed448.Sign(priv, message), signature) || !ed448.Verify(pub, message, signature) {
				t.Fatalf("%s: one-call forms", v.Name)
			}
		}
	}
}

func TestWycheproof(t *testing.T) {
	var v struct {
		NumberOfTests int
		TestGroups    []struct {
			PublicKey struct{ Pk string }
			Tests     []struct {
				TcID             int
				Msg, Sig, Result string
			}
		}
	}
	load(t, "wycheproof.json", &v)
	n := 0
	for _, g := range v.TestGroups {
		pub := unhex(t, g.PublicKey.Pk)
		for _, c := range g.Tests {
			n++
			msg, sig := unhex(t, c.Msg), unhex(t, c.Sig)
			if got := ed448.Verify(pub, msg, sig); got != (c.Result == "valid") {
				t.Errorf("tcId %d: verify %v, want %s", c.TcID, got, c.Result)
			}
		}
	}
	if n != v.NumberOfTests || n == 0 {
		t.Fatalf("ran %d of %d", n, v.NumberOfTests)
	}
}

// addOrder returns sig with the group order added to S.
func addOrder(sig []byte) []byte {
	l, _ := new(big.Int).SetString("3fffffffffffffffffffffffffffffffffffffffffffffffffffffff7cca23e9c44edb49aed63690216cc2728dc58f552378c292ab5844f3", 16)
	s := slices.Clone(sig[57:])
	slices.Reverse(s)
	b := new(big.Int).SetBytes(s)
	b.Add(b, l).FillBytes(s)
	slices.Reverse(s)
	return append(slices.Clone(sig[:57]), s...)
}

func TestRejects(t *testing.T) {
	pub, priv, err := ed448.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("message")
	sig := ed448.Sign(priv, message)
	if !ed448.Verify(pub, message, sig) {
		t.Fatal("good signature refused")
	}
	bad := func(what string, pub, message, sig []byte) {
		t.Helper()
		if ed448.Verify(pub, message, sig) {
			t.Error(what, "accepted")
		}
		if err := ed448.VerifyWithOptions(pub, message, sig, nil); !errors.Is(err, onecrypto.ErrTampered) {
			t.Error(what, err)
		}
	}
	flip := func(b []byte, i int) []byte {
		c := bytes.Clone(b)
		c[i/8] ^= 1 << (i % 8)
		return c
	}
	for i := range len(sig) * 8 {
		if i%7 == 0 || i%456 > 440 {
			bad(fmt.Sprint("signature bit ", i), pub, message, flip(sig, i))
		}
	}
	for i := range len(pub) * 8 {
		if i%5 == 0 || i > 440 {
			bad(fmt.Sprint("key bit ", i), flip(pub, i), message, sig)
		}
	}
	bad("message", pub, []byte("messagf"), sig)
	for n := range len(sig) {
		bad("truncated signature", pub, message, sig[:n])
	}
	bad("long signature", pub, message, append(bytes.Clone(sig), 0))
	bad("short key", pub[:56], message, sig)
	bad("long key", append(bytes.Clone(pub), 0), message, sig)
	bad("no key", nil, message, sig)
	other, _, _ := ed448.GenerateKey(nil)
	bad("other key", other, message, sig)
	bad("S plus the order", pub, message, addOrder(sig))

	// Keys of small order: (0, 1), (0, -1), (1, 0) and (-1, 0). With A the
	// neutral element, R = sB satisfies the equation for any message.
	p := bytes.Repeat([]byte{0xff}, 57)
	p[28], p[56] = 0xfe, 0
	one := append([]byte{1}, make([]byte, 56)...)
	minusOne := bytes.Clone(p)
	minusOne[0] = 0xfe
	zero := make([]byte, 57)
	minusZeroY := make([]byte, 57)
	minusZeroY[56] = 0x80
	forged := append(append(bytes.Clone(one), 0), make([]byte, 56)...)
	for _, key := range [][]byte{one, minusOne, zero, minusZeroY} {
		bad(fmt.Sprintf("small-order key %x", key[:2]), key, message, forged)
	}
	// Encodings that are not canonical: y = p and y = p+1, a sign bit on
	// x = 0, and stray bits in the last byte.
	pp1 := make([]byte, 57)
	copy(pp1[28:56], bytes.Repeat([]byte{0xff}, 28))
	signed := bytes.Clone(one)
	signed[56] = 0x80
	for _, key := range [][]byte{p, pp1, signed, append(bytes.Clone(pub[:56]), pub[56]|1)} {
		bad("non-canonical key", key, message, sig)
		bad("non-canonical R", pub, message, append(bytes.Clone(key), sig[57:]...))
	}
}

func TestOptions(t *testing.T) {
	pub, priv, err := ed448.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha3.SumSHAKE256([]byte("m"), 64)
	variants := []*ed448.Options{nil, {Context: "a"}, {Context: "b"}, {Prehashed: true}, {Prehashed: true, Context: "a"}}
	for i, sign := range variants {
		sig, err := priv.Sign(nil, digest, sign)
		if err != nil {
			t.Fatal(err)
		}
		for j, verify := range variants {
			if err := ed448.VerifyWithOptions(pub, digest, sig, verify); (err == nil) != (i == j) {
				t.Errorf("signed as %d, verified as %d: %v", i, j, err)
			}
		}
	}
	if sig, err := priv.Sign(nil, digest, crypto.Hash(0)); err != nil || !ed448.Verify(pub, digest, sig) {
		t.Error("crypto.Hash(0)", err)
	}
	if _, err := priv.Sign(nil, digest, crypto.SHA512); !errors.Is(err, onecrypto.ErrUnsupported) {
		t.Error("a hashed message:", err)
	}
	long := &ed448.Options{Context: string(make([]byte, 256))}
	for _, c := range []struct {
		message []byte
		opts    *ed448.Options
	}{{digest, long}, {digest[:63], &ed448.Options{Prehashed: true}}} {
		if _, err := priv.Sign(nil, c.message, c.opts); !errors.Is(err, onecrypto.ErrFormat) {
			t.Error(err)
		}
		if err := ed448.VerifyWithOptions(pub, c.message, make([]byte, 114), c.opts); !errors.Is(err, onecrypto.ErrFormat) {
			t.Error(err)
		}
	}
	if _, err := priv[:57].Sign(nil, digest, nil); !errors.Is(err, onecrypto.ErrWrongKey) {
		t.Error("short private key:", err)
	}
	if priv[:57].Public() != nil {
		t.Error("public key of a short private key")
	}
}

// A private key whose public half was altered must not change the signature:
// two signatures with different public keys and one nonce give away the key.
func TestAlteredPublicHalf(t *testing.T) {
	_, priv, err := ed448.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	altered := ed448.PrivateKey(bytes.Clone(priv))
	altered[ed448.PrivateKeySize-2] ^= 1
	if !bytes.Equal(ed448.Sign(priv, nil), ed448.Sign(altered, nil)) {
		t.Fatal("signature depends on the stored public key")
	}
	if priv.Equal(altered) || !priv.Equal(ed448.NewKeyFromSeed(priv.Seed())) {
		t.Fatal("Equal")
	}
}

func FuzzVerify(f *testing.F) {
	for _, v := range vectors(f) {
		f.Add(unhex(f, v.PublicKey), unhex(f, v.Message), unhex(f, v.Signature))
	}
	f.Fuzz(func(t *testing.T, pub, message, sig []byte) {
		if ed448.Verify(pub, message, sig) && (len(sig) != ed448.SignatureSize || len(pub) != ed448.PublicKeySize) {
			t.Fatal("wrong length accepted")
		}
	})
}

func Example() {
	pub, priv, err := ed448.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	message := []byte("attack at dawn")
	signature := ed448.Sign(priv, message)
	fmt.Println(len(signature), ed448.Verify(pub, message, signature))
	// Output: 114 true
}

func ExampleVerifyWithOptions() {
	pub, priv, err := ed448.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	// Ed448ph signs the SHAKE256 digest of the message.
	opts := &ed448.Options{Prehashed: true, Context: "example"}
	digest := sha3.SumSHAKE256([]byte("a long message"), ed448.PreHashSize)
	signature, err := priv.Sign(rand.Reader, digest, opts)
	if err != nil {
		panic(err)
	}
	fmt.Println(ed448.VerifyWithOptions(pub, digest, signature, opts))
	// Output: <nil>
}
