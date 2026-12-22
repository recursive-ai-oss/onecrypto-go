package composite_test

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/composite"
)

type hexBytes []byte

func (h *hexBytes) UnmarshalText(text []byte) error {
	b, err := hex.DecodeString(string(text))
	*h = b
	return err
}

type sigVectors struct {
	M, Ctx hexBytes
	Tests  map[string]struct{ PK, SK, S, SWithContext hexBytes }
}

type kemVectors struct {
	Tests map[string]struct{ EK, DK, C, K hexBytes }
}

func load(t testing.TB, name string, v any) {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err == nil {
		err = json.Unmarshal(b, v)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func flip(b []byte, i int) []byte {
	out := bytes.Clone(b)
	out[i] ^= 1
	return out
}

func TestSignatureVectors(t *testing.T) {
	var v sigVectors
	load(t, "sigs.json", &v)
	if len(composite.SignatureAlgorithms()) != 18 || len(v.Tests) != 18 {
		t.Fatal("18 algorithms expected")
	}
	for _, alg := range composite.SignatureAlgorithms() {
		x, ok := v.Tests[alg.String()]
		if !ok {
			t.Fatalf("no vector for %v", alg)
		}
		t.Run(alg.String(), func(t *testing.T) {
			pk, err := composite.NewPublicKey(alg, x.PK)
			if err != nil {
				t.Fatal(err)
			}
			sk, err := composite.NewPrivateKey(alg, x.SK)
			if err != nil {
				t.Fatal(err)
			}
			if !sk.PublicKey().Equal(pk) || !bytes.Equal(sk.Bytes(), x.SK) {
				t.Fatal("the private key does not give the public key")
			}
			ctx := &composite.Options{Context: string(v.Ctx)}
			if err := composite.Verify(pk, v.M, x.S, nil); err != nil {
				t.Fatal(err)
			}
			if err := composite.Verify(pk, v.M, x.SWithContext, ctx); err != nil {
				t.Fatal(err)
			}
			own, err := sk.Sign(nil, v.M, ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := composite.Verify(pk, v.M, own, ctx); err != nil {
				t.Fatal(err)
			}
			// The first half is ML-DSA, the end is the traditional signature.
			for name, bad := range map[string][]byte{
				"ML-DSA half":      flip(x.S, 40),
				"traditional half": flip(x.S, len(x.S)-1),
				"truncated":        x.S[:len(x.S)-1],
				"extended":         append(bytes.Clone(x.S), 0),
				"empty":            nil,
				"other context":    x.SWithContext,
			} {
				if err := composite.Verify(pk, v.M, bad, nil); !errors.Is(err, onecrypto.ErrTampered) {
					t.Errorf("%s: %v", name, err)
				}
			}
			if err := composite.Verify(pk, flip(v.M, 0), x.S, nil); !errors.Is(err, onecrypto.ErrTampered) {
				t.Errorf("other message: %v", err)
			}
			if _, err := sk.Sign(nil, v.M, crypto.SHA256); !errors.Is(err, onecrypto.ErrUnsupported) {
				t.Errorf("digest: %v", err)
			}
			for _, n := range []int{0, 31, 32, len(x.SK) - 1} {
				if _, err := composite.NewPrivateKey(alg, x.SK[:n]); !errors.Is(err, onecrypto.ErrFormat) {
					t.Errorf("private key cut to %d: %v", n, err)
				}
			}
			if _, err := composite.NewPublicKey(alg, x.PK[:len(x.PK)-1]); !errors.Is(err, onecrypto.ErrFormat) {
				t.Errorf("short public key: %v", err)
			}
			if _, err := composite.NewPublicKey(alg, append(bytes.Clone(x.PK), 0)); !errors.Is(err, onecrypto.ErrFormat) {
				t.Errorf("long public key: %v", err)
			}
		})
	}
}

func TestKEMVectors(t *testing.T) {
	var v kemVectors
	load(t, "kem.json", &v)
	if len(composite.KEMAlgorithms()) != 12 || len(v.Tests) != 12 {
		t.Fatal("12 algorithms expected")
	}
	for _, alg := range composite.KEMAlgorithms() {
		x, ok := v.Tests[alg.String()]
		if !ok {
			t.Fatalf("no vector for %v", alg)
		}
		t.Run(alg.String(), func(t *testing.T) {
			dk, err := composite.NewDecapsulationKey(alg, x.DK)
			if err != nil {
				t.Fatal(err)
			}
			ek, err := composite.NewEncapsulationKey(alg, x.EK)
			if err != nil {
				t.Fatal(err)
			}
			if !dk.EncapsulationKey().Equal(ek) {
				t.Fatal("the private key does not give the public key")
			}
			k, err := dk.Decapsulate(x.C)
			if err != nil || !bytes.Equal(k, x.K) {
				t.Fatalf("decapsulation: %x, %v", k, err)
			}
			shared, c, err := ek.Encapsulate()
			if err != nil {
				t.Fatal(err)
			}
			if k, err = dk.Decapsulate(c); err != nil || !bytes.Equal(k, shared) {
				t.Fatalf("round trip: %v", err)
			}
			// A changed ciphertext is refused or gives another key, and every
			// refusal reads the same.
			var refusal string
			for _, bad := range [][]byte{flip(x.C, 0), flip(x.C, len(x.C)-1), x.C[:len(x.C)-1], x.C[:1], nil, append(bytes.Clone(x.C), 0)} {
				k, err := dk.Decapsulate(bad)
				if err == nil {
					if bytes.Equal(k, x.K) && alg != composite.MLKEM768_X25519_SHA3_256 {
						t.Error("a changed ciphertext gave the same key")
					}
					continue
				}
				if !errors.Is(err, onecrypto.ErrFormat) || refusal != "" && err.Error() != refusal {
					t.Errorf("refusal: %v", err)
				}
				refusal = err.Error()
			}
			if _, err := composite.NewDecapsulationKey(alg, x.DK[:len(x.DK)-1]); !errors.Is(err, onecrypto.ErrFormat) {
				t.Errorf("short private key: %v", err)
			}
		})
	}
}

func TestGenerate(t *testing.T) {
	for _, alg := range []composite.SignatureAlgorithm{
		composite.MLDSA44_ECDSA_P256_SHA256, composite.MLDSA65_ECDSA_BrainpoolP256r1_SHA512,
		composite.MLDSA87_Ed448_SHAKE256, composite.MLDSA87_ECDSA_P521_SHA512, composite.MLDSA44_RSA2048_PSS_SHA256,
	} {
		sk, err := composite.GenerateKey(alg)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := sk.Sign(nil, []byte("m"), nil)
		if err == nil {
			err = composite.Verify(sk.PublicKey(), []byte("m"), sig, nil)
		}
		if err != nil {
			t.Fatalf("%v: %v", alg, err)
		}
	}
	for _, alg := range []composite.KEMAlgorithm{
		composite.MLKEM768_X25519_SHA3_256, composite.MLKEM768_ECDH_P256_SHA3_256,
		composite.MLKEM1024_ECDH_BrainpoolP384r1_SHA3_256, composite.MLKEM1024_X448_SHA3_256,
	} {
		dk, err := composite.GenerateDecapsulationKey(alg)
		if err != nil {
			t.Fatal(err)
		}
		k, c, err := dk.EncapsulationKey().Encapsulate()
		if err != nil {
			t.Fatal(err)
		}
		if got, err := dk.Decapsulate(c); err != nil || !bytes.Equal(got, k) {
			t.Fatalf("%v: %v", alg, err)
		}
	}
	if _, err := composite.GenerateKey(0); !errors.Is(err, onecrypto.ErrUnsupported) {
		t.Error(err)
	}
}

func FuzzKeys(f *testing.F) {
	var s sigVectors
	load(f, "sigs.json", &s)
	var k kemVectors
	load(f, "kem.json", &k)
	for _, alg := range composite.SignatureAlgorithms() {
		x := s.Tests[alg.String()]
		f.Add(uint8(alg), []byte(x.PK), []byte(x.SK))
	}
	for _, alg := range composite.KEMAlgorithms() {
		x := k.Tests[alg.String()]
		f.Add(uint8(alg)+100, []byte(x.EK), []byte(x.DK))
	}
	f.Fuzz(func(t *testing.T, n uint8, public, private []byte) {
		if n < 100 {
			alg := composite.SignatureAlgorithm(n)
			if pk, err := composite.NewPublicKey(alg, public); err == nil && !bytes.Equal(pk.Bytes(), public) {
				t.Fatal("public key changed")
			}
			if sk, err := composite.NewPrivateKey(alg, private); err == nil && !bytes.Equal(sk.Bytes(), private) {
				t.Fatal("private key changed")
			}
			return
		}
		alg := composite.KEMAlgorithm(n - 100)
		if ek, err := composite.NewEncapsulationKey(alg, public); err == nil && !bytes.Equal(ek.Bytes(), public) {
			t.Fatal("public key changed")
		}
		if dk, err := composite.NewDecapsulationKey(alg, private); err == nil && !bytes.Equal(dk.Bytes(), private) {
			t.Fatal("private key changed")
		}
	})
}

func FuzzVerifyAndDecapsulate(f *testing.F) {
	var s sigVectors
	load(f, "sigs.json", &s)
	var k kemVectors
	load(f, "kem.json", &k)
	x := s.Tests["MLDSA44-ECDSA-P256-SHA256"]
	y := k.Tests["MLKEM768-X25519-SHA3-256"]
	pk, err := composite.NewPublicKey(composite.MLDSA44_ECDSA_P256_SHA256, x.PK)
	if err != nil {
		f.Fatal(err)
	}
	dk, err := composite.NewDecapsulationKey(composite.MLKEM768_X25519_SHA3_256, y.DK)
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte(x.S), []byte(y.C))
	f.Fuzz(func(t *testing.T, signature, ciphertext []byte) {
		_ = composite.Verify(pk, s.M, signature, nil)
		_, _ = dk.Decapsulate(ciphertext)
	})
}

func ExampleVerify() {
	key, err := composite.GenerateKey(composite.MLDSA65_Ed25519_SHA512)
	if err != nil {
		panic(err)
	}
	options := &composite.Options{Context: "example"}
	signature, err := key.Sign(nil, []byte("message"), options)
	if err != nil {
		panic(err)
	}
	fmt.Println(composite.Verify(key.PublicKey(), []byte("message"), signature, options))
	// Output: <nil>
}

func ExampleDecapsulationKey_Decapsulate() {
	key, err := composite.GenerateDecapsulationKey(composite.MLKEM768_X25519_SHA3_256)
	if err != nil {
		panic(err)
	}
	shared, ciphertext, err := key.EncapsulationKey().Encapsulate()
	if err != nil {
		panic(err)
	}
	received, err := key.Decapsulate(ciphertext)
	if err != nil {
		panic(err)
	}
	fmt.Println(bytes.Equal(shared, received))
	// Output: true
}
