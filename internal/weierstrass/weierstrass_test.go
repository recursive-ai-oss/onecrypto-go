package weierstrass

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	_ "crypto/sha1"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"encoding/hex"
	"fmt"
	"math/big"
	"testing"
)

// The NIST curves are the case a = -3, for which the standard library is an
// independent implementation and RFC 6979 gives signatures.
func nist(c elliptic.Curve) *Curve {
	p := c.Params()
	h := func(v *big.Int) string { return fmt.Sprintf("%0*x", (p.BitSize+7)/8*2, v) }
	return New(h(p.P), h(new(big.Int).Sub(p.P, big.NewInt(3))), h(p.B), h(p.Gx), h(p.Gy), h(p.N))
}

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func TestRFC6979P256(t *testing.T) {
	c := nist(elliptic.P256())
	x := unhex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721")
	public := unhex("0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6" +
		"7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299")
	q := c.BaseMult(x)
	if got, _ := c.Encode(&q); !bytes.Equal(got, public) {
		t.Fatal("public key")
	}
	// Appendix A.2.5.
	for _, v := range []struct {
		hash          crypto.Hash
		message, r, s string
	}{
		{crypto.SHA1, "sample", "61340c88c3aaebeb4f6d667f672ca9759a6ccaa9fa8811313039ee4a35471d32", "6d7f147dac089441bb2e2fe8f7a3fa264b9c475098fdcf6e00d7c996e1b8b7eb"},
		{crypto.SHA224, "sample", "53b2fff5d1752b2c689df257c04c40a587fababb3f6fc2702f1343af7ca9aa3f", "b9afb64fdc03dc1a131c7d2386d11e349f070aa432a4acc918bea988bf75c74c"},
		{crypto.SHA256, "sample", "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716", "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"},
		{crypto.SHA384, "sample", "0eafea039b20e9b42309fb1d89e213057cbf973dc0cfc8f129edddc800ef7719", "4861f0491e6998b9455193e34e7b0d284ddd7149a74b95b9261f13abde940954"},
		{crypto.SHA512, "sample", "8496a60b5e9b47c825488827e0495b0e3fa109ec4568fd3f8d1097678eb97f00", "2362ab1adbe2b8adf9cb9edab740ea6049c028114f2460f96554f61fae3302fe"},
		{crypto.SHA1, "test", "0cbcc86fd6abd1d99e703e1ec50069ee5c0b4ba4b9ac60e409e8ec5910d81a89", "01b9d7b73dfaa60d5651ec4591a0136f87653e0fd780c3b1bc872ffdeae479b1"},
		{crypto.SHA256, "test", "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367", "019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083"},
		{crypto.SHA512, "test", "461d93f31b6540894788fd206c07cfa0cc35f46fa3c91816fff1040ad1581a04", "39af9f15de0db8d97e72719c74820d304ce5226e32dedae67519e840d1194e55"},
	} {
		h := v.hash.New()
		h.Write([]byte(v.message))
		digest := h.Sum(nil)
		r, s := c.Sign(x, digest, v.hash.New, nil)
		if !bytes.Equal(r, unhex(v.r)) || !bytes.Equal(s, unhex(v.s)) {
			t.Fatalf("%v %s: r %x s %x", v.hash, v.message, r, s)
		}
		if !c.Verify(&q, digest, r, s) {
			t.Fatalf("%v %s: not verified", v.hash, v.message)
		}
	}
}

func TestAgainstStandardLibrary(t *testing.T) {
	for _, std := range []struct {
		curve elliptic.Curve
		ecdh  ecdh.Curve
	}{{elliptic.P256(), ecdh.P256()}, {elliptic.P384(), ecdh.P384()}} {
		c := nist(std.curve)
		for range 40 {
			theirs, err := ecdsa.GenerateKey(std.curve, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			e, err := theirs.ECDH()
			if err != nil {
				t.Fatal(err)
			}
			d, public := e.Bytes(), e.PublicKey().Bytes()
			q := c.BaseMult(d)
			if got, ok := c.Encode(&q); !ok || !bytes.Equal(got, public) {
				t.Fatal("public key differs")
			}

			peer, _ := std.ecdh.GenerateKey(rand.Reader)
			want, _ := e.ECDH(peer.PublicKey())
			p, ok := c.Decode(peer.PublicKey().Bytes())
			if got, ok2 := c.SharedX(&p, d); !ok || !ok2 || !bytes.Equal(got, want) {
				t.Fatal("shared secret differs")
			}

			digest := make([]byte, 20+len(d)%13)
			rand.Read(digest)
			extra := make([]byte, 32)
			rand.Read(extra)
			r, s := c.Sign(d, digest, crypto.SHA256.New, extra)
			if !ecdsa.Verify(&theirs.PublicKey, digest, new(big.Int).SetBytes(r), new(big.Int).SetBytes(s)) {
				t.Fatal("crypto/ecdsa refuses the signature")
			}
			br, bs, err := ecdsa.Sign(rand.Reader, theirs, digest)
			if err != nil || !c.Verify(&q, digest, br.Bytes(), bs.Bytes()) {
				t.Fatal("a signature of crypto/ecdsa is refused", err)
			}
		}
	}
}

// The complete formulas must hold for equal, opposite and infinite operands,
// and the order of the generator must be n.
func TestExceptionalPoints(t *testing.T) {
	c := nist(elliptic.P256())
	n := elliptic.P256().Params().N
	k := func(v *big.Int) []byte { return v.FillBytes(make([]byte, 32)) }
	g := c.BaseMult(k(big.NewInt(1)))
	for _, v := range []*big.Int{new(big.Int), n} {
		p := c.BaseMult(k(v))
		if _, ok := c.Encode(&p); ok {
			t.Fatal("multiple of the order is not infinity")
		}
	}
	minus := c.BaseMult(k(new(big.Int).Sub(n, big.NewInt(1))))
	var sum, dbl Point
	c.add(&sum, &g, &minus)
	if _, ok := c.Encode(&sum); ok {
		t.Fatal("G + -G")
	}
	c.add(&dbl, &g, &g)
	two := c.BaseMult(k(big.NewInt(2)))
	a, _ := c.Encode(&dbl)
	b, _ := c.Encode(&two)
	if !bytes.Equal(a, b) {
		t.Fatal("G + G")
	}
	inf := c.infinity()
	c.add(&sum, &inf, &g)
	a, _ = c.Encode(&sum)
	b, _ = c.Encode(&g)
	if !bytes.Equal(a, b) {
		t.Fatal("0 + G")
	}
}
