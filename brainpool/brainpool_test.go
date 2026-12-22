package brainpool_test

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/brainpool"
)

var (
	_ onecrypto.KeyAgreer = (*brainpool.PrivateKey)(nil)
	_ crypto.Signer       = (*brainpool.PrivateKey)(nil)
)

var curves = []struct {
	curve *brainpool.Curve
	hash  crypto.Hash
	bits  string
}{
	{brainpool.P256r1(), crypto.SHA256, "P256r1"},
	{brainpool.P384r1(), crypto.SHA384, "P384r1"},
	{brainpool.P512r1(), crypto.SHA512, "P512r1"},
}

// The content of SubjectPublicKeyInfo before an uncompressed point
// (RFC 5480, RFC 5639).
var spki = map[*brainpool.Curve]string{
	brainpool.P256r1(): "305a301406072a8648ce3d020106092b2403030208010107034200",
	brainpool.P384r1(): "307a301406072a8648ce3d020106092b240303020801010b036200",
	brainpool.P512r1(): "30819b301406072a8648ce3d020106092b240303020801010d03818200",
}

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

func TestWycheproofECDH(t *testing.T) {
	for _, c := range curves {
		var v struct {
			NumberOfTests int
			TestGroups    []struct {
				Tests []struct {
					TcID                            int
					Public, Private, Shared, Result string
				}
			}
		}
		load(t, "ecdh_brainpool"+c.bits+".json", &v)
		n := 0
		for _, g := range v.TestGroups {
			for _, x := range g.Tests {
				n++
				d := bytes.TrimLeft(unhex(t, x.Private), "\x00")
				d = append(make([]byte, c.curve.Size()-len(d)), d...)
				key, err := brainpool.NewPrivateKey(c.curve, d)
				if err != nil {
					t.Fatalf("%s tcId %d: %v", c.bits, x.TcID, err)
				}
				point, ok := bytes.CutPrefix(unhex(t, x.Public), unhex(t, spki[c.curve]))
				var got []byte
				if ok {
					got, err = key.SharedSecret(point)
				}
				switch {
				case x.Result == "invalid":
					if ok && err == nil {
						t.Errorf("%s tcId %d accepted", c.bits, x.TcID)
					}
				case x.Result == "valid" && (!ok || err != nil):
					t.Errorf("%s tcId %d refused: %v", c.bits, x.TcID, err)
				case ok && err == nil && !bytes.Equal(got, unhex(t, x.Shared)):
					t.Errorf("%s tcId %d: wrong secret", c.bits, x.TcID)
				}
			}
		}
		if n != v.NumberOfTests || n == 0 {
			t.Fatalf("ran %d of %d", n, v.NumberOfTests)
		}
	}
}

type signatureVector struct {
	TcID             int
	Msg, Sig, Result string
}

type signatureFile struct {
	NumberOfTests int
	TestGroups    []struct {
		PublicKey struct{ Uncompressed string }
		Tests     []signatureVector
	}
}

func TestWycheproofECDSA(t *testing.T) {
	for _, c := range curves {
		var v signatureFile
		load(t, fmt.Sprintf("ecdsa_brainpool%s_sha%d.json", c.bits, c.hash.Size()*8), &v)
		n := 0
		for _, g := range v.TestGroups {
			pub, err := brainpool.NewPublicKey(c.curve, unhex(t, g.PublicKey.Uncompressed))
			if err != nil {
				t.Fatal(err)
			}
			for _, x := range g.Tests {
				n++
				h := c.hash.New()
				h.Write(unhex(t, x.Msg))
				got := brainpool.VerifyASN1(pub, h.Sum(nil), unhex(t, x.Sig))
				if x.Result != "acceptable" && got != (x.Result == "valid") {
					t.Errorf("%s tcId %d: verify %v, want %s", c.bits, x.TcID, got, x.Result)
				}
			}
		}
		if n != v.NumberOfTests || n == 0 {
			t.Fatalf("ran %d of %d", n, v.NumberOfTests)
		}
	}
}

func TestSign(t *testing.T) {
	for _, c := range curves {
		key, err := brainpool.GenerateKey(c.curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		other, err := brainpool.GenerateKey(c.curve, nil)
		if err != nil {
			t.Fatal(err)
		}
		h := c.hash.New()
		h.Write([]byte("message"))
		digest := h.Sum(nil)

		first, err := key.Sign(nil, digest, c.hash)
		if err != nil {
			t.Fatal(err)
		}
		again, _ := key.Sign(nil, digest, c.hash)
		hedged, err := key.Sign(rand.Reader, digest, c.hash)
		if err != nil {
			t.Fatal(err)
		}
		asn1, err := brainpool.SignASN1(nil, key, digest)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(first, again) || bytes.Equal(first, hedged) || bytes.Equal(hedged, asn1) {
			t.Fatal("determinism")
		}
		for _, sig := range [][]byte{first, hedged, asn1} {
			if !brainpool.VerifyASN1(key.PublicKey(), digest, sig) {
				t.Fatal("not verified")
			}
			if brainpool.VerifyASN1(other.PublicKey(), digest, sig) {
				t.Fatal("verified under another key")
			}
			for i := range sig {
				bad := bytes.Clone(sig)
				bad[i] ^= 1
				if brainpool.VerifyASN1(key.PublicKey(), digest, bad) {
					t.Fatal("altered signature verified, byte", i)
				}
				if brainpool.VerifyASN1(key.PublicKey(), digest, sig[:i]) {
					t.Fatal("truncated signature verified, length", i)
				}
			}
			if brainpool.VerifyASN1(key.PublicKey(), digest, append(bytes.Clone(sig), 0)) {
				t.Fatal("trailing byte accepted")
			}
		}
		bad := bytes.Clone(digest)
		bad[0] ^= 1
		if brainpool.VerifyASN1(key.PublicKey(), bad, first) || brainpool.VerifyASN1(key.PublicKey(), nil, first) ||
			brainpool.VerifyASN1(nil, digest, first) {
			t.Fatal("accepted")
		}
		zero := make([]byte, c.curve.Size())
		if brainpool.Verify(key.PublicKey(), digest, zero, zero) || brainpool.Verify(key.PublicKey(), digest, nil, nil) {
			t.Fatal("zero signature accepted")
		}

		if _, err := key.Sign(nil, digest, nil); !errors.Is(err, onecrypto.ErrUnsupported) {
			t.Error("deterministic without a hash:", err)
		}
		if _, err := key.Sign(nil, digest[1:], c.hash); !errors.Is(err, onecrypto.ErrUnsupported) {
			t.Error("deterministic with a short digest:", err)
		}
		if _, err := key.Sign(rand.Reader, nil, c.hash); !errors.Is(err, onecrypto.ErrFormat) {
			t.Error("empty digest:", err)
		}
		if _, err := key.Sign(io.LimitReader(rand.Reader, 31), digest, c.hash); err == nil {
			t.Error("a failing random source was ignored")
		}
		// Digests longer and shorter than the order.
		long, short := sha512.Sum512(digest), sha256.Sum256(digest)
		for _, d := range [][]byte{long[:], short[:], digest[:1]} {
			sig, err := key.Sign(rand.Reader, d, nil)
			if err != nil || !brainpool.VerifyASN1(key.PublicKey(), d, sig) {
				t.Error("digest of", len(d), "bytes:", err)
			}
		}
	}
}

func TestKeys(t *testing.T) {
	for i, c := range curves {
		key, err := brainpool.GenerateKey(c.curve, nil)
		if err != nil {
			t.Fatal(err)
		}
		again, err := brainpool.NewPrivateKey(c.curve, key.Bytes())
		if err != nil || !key.Equal(again) || !key.PublicKey().Equal(again.Public()) {
			t.Fatal("round trip", err)
		}
		peer, _ := brainpool.GenerateKey(c.curve, nil)
		a, err1 := key.ECDH(peer.PublicKey())
		b, err2 := peer.SharedSecret(key.PublicKey().Bytes())
		if err1 != nil || err2 != nil || !bytes.Equal(a, b) || len(a) != c.curve.Size() {
			t.Fatal("ECDH", err1, err2)
		}
		if key.Equal(peer) || key.PublicKey().Equal(peer.Public()) {
			t.Error("different keys are equal")
		}

		size := c.curve.Size()
		for _, d := range [][]byte{make([]byte, size), bytes.Repeat([]byte{0xff}, size), key.Bytes()[1:], append([]byte{0}, key.Bytes()...), nil} {
			if _, err := brainpool.NewPrivateKey(c.curve, d); !errors.Is(err, onecrypto.ErrFormat) {
				t.Errorf("private key %x accepted", d)
			}
		}

		point := key.PublicKey().Bytes()
		offCurve := bytes.Clone(point)
		offCurve[len(offCurve)-1] ^= 1
		compressed := append([]byte{2 | point[len(point)-1]&1}, point[1:1+size]...)
		hybrid := bytes.Clone(point)
		hybrid[0] = 6 | point[len(point)-1]&1
		huge := append([]byte{4}, bytes.Repeat([]byte{0xff}, 2*size)...)
		origin := append([]byte{4}, make([]byte, 2*size)...)
		for _, p := range [][]byte{nil, {0}, offCurve, compressed, hybrid, huge, origin, point[:len(point)-1], append(bytes.Clone(point), 0)} {
			if _, err := brainpool.NewPublicKey(c.curve, p); !errors.Is(err, onecrypto.ErrFormat) {
				t.Errorf("public key %x accepted", p)
			}
			if _, err := key.SharedSecret(p); !errors.Is(err, onecrypto.ErrFormat) {
				t.Errorf("shared secret from %x", p)
			}
		}
		foreign, _ := brainpool.GenerateKey(curves[(i+1)%3].curve, nil)
		if _, err := key.ECDH(foreign.PublicKey()); !errors.Is(err, onecrypto.ErrWrongKey) {
			t.Error("another curve:", err)
		}
		if _, err := key.ECDH(nil); !errors.Is(err, onecrypto.ErrWrongKey) {
			t.Error("no key:", err)
		}
	}
	for _, c := range []*brainpool.Curve{nil, new(brainpool.Curve)} {
		if _, err := brainpool.GenerateKey(c, nil); !errors.Is(err, onecrypto.ErrUnsupported) {
			t.Error("no curve:", err)
		}
		if _, err := brainpool.NewPublicKey(c, nil); !errors.Is(err, onecrypto.ErrUnsupported) {
			t.Error("no curve:", err)
		}
	}
	var none brainpool.PublicKey
	if brainpool.Verify(&none, []byte{1}, []byte{1}, []byte{1}) {
		t.Error("zero public key verified")
	}
}

func FuzzVerifyASN1(f *testing.F) {
	var v signatureFile
	load(f, "ecdsa_brainpoolP256r1_sha256.json", &v)
	g := v.TestGroups[0]
	pub, err := brainpool.NewPublicKey(brainpool.P256r1(), unhex(f, g.PublicKey.Uncompressed))
	if err != nil {
		f.Fatal(err)
	}
	for _, x := range g.Tests {
		f.Add(unhex(f, x.Sig))
	}
	digest := sha256.Sum256(nil)
	f.Fuzz(func(t *testing.T, sig []byte) {
		brainpool.VerifyASN1(pub, digest[:], sig)
	})
}

func FuzzNewPublicKey(f *testing.F) {
	key, err := brainpool.GenerateKey(brainpool.P256r1(), nil)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(key.PublicKey().Bytes())
	f.Fuzz(func(t *testing.T, point []byte) {
		if k, err := brainpool.NewPublicKey(brainpool.P256r1(), point); err == nil && !bytes.Equal(k.Bytes(), point) {
			t.Fatal("encoding changed")
		}
	})
}

func Example() {
	curve := brainpool.P256r1()
	key, err := brainpool.GenerateKey(curve, rand.Reader)
	if err != nil {
		panic(err)
	}
	digest := sha256.Sum256([]byte("attack at dawn"))
	signature, err := key.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		panic(err)
	}
	fmt.Println(curve, brainpool.VerifyASN1(key.PublicKey(), digest[:], signature))

	peer, err := brainpool.GenerateKey(curve, rand.Reader)
	if err != nil {
		panic(err)
	}
	a, err := key.ECDH(peer.PublicKey())
	if err != nil {
		panic(err)
	}
	b, err := peer.ECDH(key.PublicKey())
	if err != nil {
		panic(err)
	}
	// Feed the secret to a KDF before using it.
	fmt.Println(bytes.Equal(a, b))
	// Output:
	// brainpoolP256r1 true
	// true
}
