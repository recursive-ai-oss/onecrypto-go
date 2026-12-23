package ffdh_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/ffdh"
)

var named = map[string]*ffdh.Group{
	"legacy-modp768": ffdh.LegacyMODP768(), "legacy-modp1024": ffdh.LegacyMODP1024(),
	"modp1536": ffdh.MODP1536(), "modp2048": ffdh.MODP2048(), "modp3072": ffdh.MODP3072(),
	"modp4096": ffdh.MODP4096(), "modp6144": ffdh.MODP6144(), "modp8192": ffdh.MODP8192(),
}

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// floorPi returns the integer part of 2^n * pi, by Machin's formula.
func floorPi(n uint) *big.Int {
	const guard = 64
	one := new(big.Int).Lsh(big.NewInt(1), n+guard)
	atan := func(x int64) *big.Int {
		power := new(big.Int).Div(one, big.NewInt(x))
		sum := new(big.Int).Set(power)
		sign := int64(1)
		for k := int64(3); power.Sign() != 0; k += 2 {
			power.Div(power, big.NewInt(x*x))
			sign = -sign
			term := new(big.Int).Div(power, big.NewInt(k))
			sum.Add(sum, term.Mul(term, big.NewInt(sign)))
		}
		return sum
	}
	pi := new(big.Int).Mul(atan(5), big.NewInt(16))
	pi.Sub(pi, new(big.Int).Mul(atan(239), big.NewInt(4)))
	return pi.Rsh(pi, guard)
}

// Each prime is 2^n - 2^(n-64) - 1 + 2^64 * (floor(2^(n-130) pi) + c), the
// formula RFC 2409 and RFC 3526 give with it.
func TestPrimes(t *testing.T) {
	for name, c := range map[string]int64{
		"legacy-modp768": 149686, "legacy-modp1024": 129093, "modp1536": 741804, "modp2048": 124476,
		"modp3072": 1690314, "modp4096": 240904, "modp6144": 929484, "modp8192": 4743158,
	} {
		g := named[name]
		n := uint(g.Bits())
		pow := func(n uint) *big.Int { return new(big.Int).Lsh(big.NewInt(1), n) }
		want := new(big.Int).Sub(pow(n), pow(n-64))
		want.Sub(want, big.NewInt(1))
		want.Add(want, new(big.Int).Lsh(new(big.Int).Add(floorPi(n-130), big.NewInt(c)), 64))
		if got := new(big.Int).SetBytes(g.P()); got.Cmp(want) != 0 {
			t.Errorf("%s does not match its formula", name)
		}
		if g.Size() != int(n)/8 || !bytes.Equal(g.G(), []byte{2}) {
			t.Errorf("%s: size %d, generator %x", name, g.Size(), g.G())
		}
	}
}

func TestOpenSSL(t *testing.T) {
	var vectors []struct {
		Name, Group, P, G, Shared string
		PrivateKey                string `json:"private_key"`
		PublicKey                 string `json:"public_key"`
		PeerPublic                string `json:"peer_public"`
	}
	b, err := os.ReadFile("testdata/openssl.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) != 13 {
		t.Fatalf("%d vectors", len(vectors))
	}
	for _, v := range vectors {
		if testing.Short() && len(v.PublicKey) > 2*512 {
			continue
		}
		g := named[v.Group]
		if v.Group == "" {
			if g, err = ffdh.NewGroup(unhex(v.P), unhex(v.G)); err != nil {
				t.Fatalf("%s: %v", v.Name, err)
			}
		}
		key, err := g.NewPrivateKey(unhex(v.PrivateKey))
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		if got := key.PublicKey().Bytes(); !bytes.Equal(got, unhex(v.PublicKey)) {
			t.Errorf("%s: public key %x", v.Name, got)
		}
		got, err := key.SharedSecret(unhex(v.PeerPublic))
		if err != nil || !bytes.Equal(got, unhex(v.Shared)) {
			t.Errorf("%s: shared %x, %v", v.Name, got, err)
		}
	}
}

// Generated keys of two parties agree, with the shortest and the default
// exponent.
func TestAgreement(t *testing.T) {
	for _, g := range []*ffdh.Group{ffdh.LegacyMODP768(), ffdh.MODP2048()} {
		a, err := g.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		b, err := g.GenerateKeyOfLength(min(225, g.Bits()-2))
		if err != nil {
			t.Fatal(err)
		}
		ab, err1 := a.SharedSecret(b.PublicKey().Bytes())
		ba, err2 := b.SharedSecret(a.PublicKey().Bytes())
		if err1 != nil || err2 != nil || !bytes.Equal(ab, ba) || len(ab) != g.Size() {
			t.Errorf("%d bits: %x %x %v %v", g.Bits(), ab, ba, err1, err2)
		}
		again, err := g.NewPrivateKey(a.Bytes())
		if err != nil || !again.Equal(a) || !again.PublicKey().Equal(a.PublicKey()) || a.Equal(b) {
			t.Errorf("%d bits: a key read back differs (%v)", g.Bits(), err)
		}
		if s := fmt.Sprintf("%v %+v %#v", a, *a, *a); bytes.Contains([]byte(s), []byte(fmt.Sprint(a.Bytes()))) {
			t.Errorf("formatting shows the key: %s", s)
		}
	}
}

func TestExponentLength(t *testing.T) {
	g := ffdh.MODP2048()
	for n, want := range map[int]error{
		0: onecrypto.ErrPolicy, 223: onecrypto.ErrPolicy, 2047: onecrypto.ErrFormat, 224: nil, 2046: nil,
	} {
		if _, err := g.GenerateKeyOfLength(n); !errors.Is(err, want) {
			t.Errorf("%d bits: %v", n, err)
		}
	}
}

func TestRefusals(t *testing.T) {
	g := ffdh.MODP2048()
	p := new(big.Int).SetBytes(g.P())
	num := func(d int64) []byte { return new(big.Int).Add(p, big.NewInt(d)).Bytes() }
	key, err := g.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	for name, y := range map[string][]byte{
		"empty": nil, "0": {0}, "1": {1}, "p-1": num(-1), "p": num(0), "p+1": num(1), "longer": append([]byte{1}, num(-5)...),
	} {
		if _, err := key.SharedSecret(y); !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("peer %s: %v", name, err)
		}
		if _, err := g.NewPrivateKey(y); !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("private %s: %v", name, err)
		}
	}
	for name, y := range map[string][]byte{"2": {2}, "p-2": num(-2)} {
		if _, err := g.NewPublicKey(y); err != nil {
			t.Errorf("peer %s: %v", name, err)
		}
		if _, err := g.NewPrivateKey(y); err != nil {
			t.Errorf("private %s: %v", name, err)
		}
	}
	// 2 has order q, so 2^q is 1.
	q := new(big.Int).Rsh(p, 1)
	degenerate, err := g.NewPrivateKey(q.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := degenerate.SharedSecret([]byte{2}); !errors.Is(err, onecrypto.ErrFormat) {
		t.Errorf("secret of 1: %v", err)
	}

	for name, c := range map[string]struct {
		p, g []byte
		want error
	}{
		"2047 bits":   {new(big.Int).Rsh(p, 1).Bytes(), []byte{2}, onecrypto.ErrPolicy},
		"1024 bits":   {ffdh.LegacyMODP1024().P(), []byte{2}, onecrypto.ErrPolicy},
		"nothing":     {nil, []byte{2}, onecrypto.ErrPolicy},
		"8200 bits":   {bytes.Repeat([]byte{0xff}, 1025), []byte{2}, onecrypto.ErrLimit},
		"even":        {num(-1), []byte{2}, onecrypto.ErrFormat},
		"1 mod 4":     {num(-2), []byte{2}, onecrypto.ErrFormat},
		"7 mod 12":    {num(-4), []byte{2}, onecrypto.ErrFormat},
		"generator 0": {num(0), nil, onecrypto.ErrFormat},
		"generator 1": {num(0), []byte{1}, onecrypto.ErrFormat},
		"generator":   {num(0), num(-1), onecrypto.ErrFormat},
	} {
		if _, err := ffdh.NewGroup(c.p, c.g); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
}

func Example() {
	g := ffdh.MODP2048()
	alice, err := g.GenerateKey()
	if err != nil {
		panic(err)
	}
	bob, err := g.GenerateKey()
	if err != nil {
		panic(err)
	}
	// Each side sends its public value; the protocol must authenticate them.
	a, err := alice.SharedSecret(bob.PublicKey().Bytes())
	if err != nil {
		panic(err)
	}
	b, err := bob.SharedSecret(alice.PublicKey().Bytes())
	if err != nil {
		panic(err)
	}
	fmt.Println(len(a), bytes.Equal(a, b))
	// Output: 256 true
}

// What a peer sends is read or refused, never more.
func FuzzPeer(f *testing.F) {
	g := ffdh.LegacyMODP768()
	key, err := g.NewPrivateKey(bytes.Repeat([]byte{3}, 20))
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte{0, 0, 2})
	f.Add(g.P())
	f.Add(key.PublicKey().Bytes())
	f.Fuzz(func(t *testing.T, peer []byte) {
		pub, err := g.NewPublicKey(peer)
		if err != nil {
			return
		}
		if !bytes.Equal(bytes.TrimLeft(pub.Bytes(), "\x00"), bytes.TrimLeft(peer, "\x00")) {
			t.Fatal("value changed")
		}
		if secret, err := key.SharedSecret(peer); err == nil && len(secret) != g.Size() {
			t.Fatal("secret of the wrong length")
		}
	})
}

func FuzzNewGroup(f *testing.F) {
	f.Add(ffdh.MODP2048().P(), []byte{2})
	f.Add([]byte{11}, []byte{1})
	f.Fuzz(func(t *testing.T, p, g []byte) {
		group, err := ffdh.NewGroup(p, g)
		if err == nil && (group.Bits() < 2048 || group.Bits() > 8192 || group.P()[group.Size()-1]&3 != 3) {
			t.Fatal("accepted a group outside the rules")
		}
	})
}

// A key is the same key however its exponent was padded.
func TestEqualPadded(t *testing.T) {
	g := ffdh.MODP2048()
	key, err := g.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{g.Size(), g.Size() + 3} {
		padded := make([]byte, n)
		copy(padded[n-len(key.Bytes()):], key.Bytes())
		other, err := g.NewPrivateKey(padded)
		if err != nil || !key.Equal(other) || !other.Equal(key) {
			t.Errorf("padded to %d bytes: not equal (%v)", n, err)
		}
	}
}

func TestZeroValue(t *testing.T) {
	var zero ffdh.PrivateKey
	peer, err := ffdh.MODP2048().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zero.SharedSecret(peer.PublicKey().Bytes()); !errors.Is(err, onecrypto.ErrWrongKey) {
		t.Error(err)
	}
	if zero.Equal(&zero) || zero.Equal(peer) || peer.Equal(&zero) {
		t.Error("a zero value equals something")
	}
}
