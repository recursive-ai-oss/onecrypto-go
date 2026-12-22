package x448_test

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/x448"
)

var _ onecrypto.KeyAgreer = (*x448.PrivateKey)(nil)

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func load(t *testing.T, name string, v any) {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err == nil {
		err = json.Unmarshal(data, v)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func shared(t *testing.T, private, public []byte) ([]byte, error) {
	t.Helper()
	k, err := x448.NewPrivateKey(private)
	if err != nil {
		return nil, err
	}
	return k.SharedSecret(public)
}

func TestRFC7748(t *testing.T) {
	var v struct {
		Function []struct{ Scalar, U, Out string }
		Iterated map[string]string
		DH       struct{ AlicePrivate, AlicePublic, BobPrivate, BobPublic, Shared string }
	}
	load(t, "rfc7748.json", &v)
	for _, f := range v.Function {
		got, err := shared(t, unhex(t, f.Scalar), unhex(t, f.U))
		if err != nil || !bytes.Equal(got, unhex(t, f.Out)) {
			t.Fatalf("function vector: %v", err)
		}
	}
	k, u := make([]byte, 56), make([]byte, 56)
	k[0], u[0] = 5, 5
	for i := 1; i <= 1000; i++ {
		out, err := shared(t, k, u)
		if err != nil {
			t.Fatal(err)
		}
		k, u = out, k
		if want, ok := v.Iterated[fmt.Sprint(i)]; ok && !bytes.Equal(k, unhex(t, want)) {
			t.Fatalf("after %d iterations", i)
		}
	}
	for _, side := range [][3]string{{v.DH.AlicePrivate, v.DH.AlicePublic, v.DH.BobPublic}, {v.DH.BobPrivate, v.DH.BobPublic, v.DH.AlicePublic}} {
		key, err := x448.NewPrivateKey(unhex(t, side[0]))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(key.PublicKey().Bytes(), unhex(t, side[1])) {
			t.Fatal("public key")
		}
		s, err := key.SharedSecret(unhex(t, side[2]))
		if err != nil || !bytes.Equal(s, unhex(t, v.DH.Shared)) {
			t.Fatal("shared secret", err)
		}
	}
}

func TestWycheproof(t *testing.T) {
	var v struct {
		NumberOfTests int
		TestGroups    []struct {
			Tests []struct {
				TcID                            int
				Public, Private, Shared, Result string
			}
		}
	}
	load(t, "wycheproof.json", &v)
	n := 0
	for _, g := range v.TestGroups {
		for _, c := range g.Tests {
			n++
			want := unhex(t, c.Shared)
			got, err := shared(t, unhex(t, c.Private), unhex(t, c.Public))
			switch {
			case bytes.Equal(want, make([]byte, len(want))), c.Result == "invalid":
				if err == nil {
					t.Errorf("tcId %d accepted", c.TcID)
				}
			case err != nil && c.Result == "valid":
				t.Errorf("tcId %d refused: %v", c.TcID, err)
			case err == nil && !bytes.Equal(got, want):
				t.Errorf("tcId %d: wrong secret", c.TcID)
			}
		}
	}
	if n != v.NumberOfTests || n == 0 {
		t.Fatalf("ran %d of %d", n, v.NumberOfTests)
	}
}

func TestRejects(t *testing.T) {
	key, err := x448.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Small-order points and their encodings above p: 0, 1, p-1, p, p+1.
	p := bytes.Repeat([]byte{0xff}, 56)
	p[28] = 0xfe
	pm1, pp1 := bytes.Clone(p), bytes.Clone(p)
	pm1[0] = 0xfe
	clear(pp1[:28])
	pp1[28] = 0xff
	for _, u := range [][]byte{make([]byte, 56), append([]byte{1}, make([]byte, 55)...), pm1, p, pp1} {
		if s, err := key.SharedSecret(u); !errors.Is(err, onecrypto.ErrFormat) || s != nil {
			t.Errorf("small-order point %x accepted: %v", u, err)
		}
	}
	for _, n := range []int{0, 55, 57} {
		if _, err := x448.NewPublicKey(make([]byte, n)); !errors.Is(err, onecrypto.ErrFormat) {
			t.Error("public key length", n)
		}
		if _, err := x448.NewPrivateKey(make([]byte, n)); !errors.Is(err, onecrypto.ErrFormat) {
			t.Error("private key length", n)
		}
		if _, err := key.SharedSecret(make([]byte, n)); !errors.Is(err, onecrypto.ErrFormat) {
			t.Error("shared secret input length", n)
		}
	}
	if _, err := key.ECDH(nil); !errors.Is(err, onecrypto.ErrFormat) {
		t.Error("nil public key")
	}
	other, _ := x448.GenerateKey(nil)
	copy1, _ := x448.NewPrivateKey(key.Bytes())
	if !key.Equal(copy1) || key.Equal(other) || key.Equal(crypto.PrivateKey(nil)) ||
		!key.PublicKey().Equal(copy1.Public()) || key.PublicKey().Equal(other.Public()) {
		t.Error("Equal")
	}
}

func FuzzSharedSecret(f *testing.F) {
	f.Add(make([]byte, 56), bytes.Repeat([]byte{0xff}, 56))
	f.Add(bytes.Repeat([]byte{7}, 56), append([]byte{5}, make([]byte, 55)...))
	f.Fuzz(func(t *testing.T, private, public []byte) {
		k, err := x448.NewPrivateKey(private)
		if err != nil {
			return
		}
		s, err := k.SharedSecret(public)
		if err == nil && len(s) != x448.SharedSize {
			t.Fatal("length")
		}
	})
}

func Example() {
	alice, err := x448.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	bob, err := x448.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	a, err := alice.ECDH(bob.PublicKey())
	if err != nil {
		panic(err)
	}
	b, err := bob.ECDH(alice.PublicKey())
	if err != nil {
		panic(err)
	}
	// Feed the secret and both public keys to a KDF before using it.
	fmt.Println(len(a), bytes.Equal(a, b))
	// Output: 56 true
}

// Clamping turns the zero scalar of a zero value into a usable one that
// everybody knows.
func TestZeroPrivateKey(t *testing.T) {
	peer, err := x448.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var zero x448.PrivateKey
	if _, err := zero.ECDH(peer.PublicKey()); !errors.Is(err, onecrypto.ErrWrongKey) {
		t.Errorf("ECDH: got %v, want ErrWrongKey", err)
	}
	if _, err := zero.SharedSecret(peer.PublicKey().Bytes()); !errors.Is(err, onecrypto.ErrWrongKey) {
		t.Errorf("SharedSecret: got %v, want ErrWrongKey", err)
	}
}
