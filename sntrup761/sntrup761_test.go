package sntrup761

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"testing"
)

type kat struct{ Count, Pk, Sk, Ct, Ss string }

func kats(t testing.TB) (v []kat) {
	name := "testdata/kat.json"
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if len(v) < 10 {
		t.Fatalf("%d vectors", len(v))
	}
	return v
}

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// Decapsulation encrypts again and compares, so these also check the
// encryption and every encoding. The public key is rebuilt from f and 1/g,
// which checks both inversions.
func TestKAT(t *testing.T) {
	for _, v := range kats(t) {
		dk, err := NewDecapsulationKey(unhex(v.Sk))
		if err != nil {
			t.Fatalf("%s: %v", v.Count, err)
		}
		got, err := dk.Decapsulate(unhex(v.Ct))
		if err != nil || !bytes.Equal(got, unhex(v.Ss)) {
			t.Errorf("%s: shared key %x, %v", v.Count, got, err)
		}
		if !bytes.Equal(dk.Bytes(), unhex(v.Sk)) || !bytes.Equal(dk.EncapsulationKey().Bytes(), unhex(v.Pk)) {
			t.Errorf("%s: the key does not encode back", v.Count)
		}
		var g small
		if inverse3(&g, &dk.ginv) != 0 {
			t.Fatalf("%s: 1/g has no inverse", v.Count)
		}
		var finv, h poly
		inverseThree(&finv, &dk.f)
		mul(&h, &finv, &g)
		if got := encodePublic(nil, &h); !bytes.Equal(got, unhex(v.Pk)) {
			t.Errorf("%s: g/(3f) is not the public key", v.Count)
		}
	}
}

func TestRoundTrip(t *testing.T) {
	for range 8 {
		dk, err := GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		ek, err := NewEncapsulationKey(dk.EncapsulationKey().Bytes())
		if err != nil || !ek.Equal(dk.Public()) {
			t.Fatal(err)
		}
		again, err := NewDecapsulationKey(dk.Bytes())
		if err != nil || !again.Equal(dk) {
			t.Fatal(err)
		}
		key, ciphertext := ek.Encapsulate()
		if len(key) != SharedKeySize || len(ciphertext) != CiphertextSize {
			t.Fatal(len(key), len(ciphertext))
		}
		got, err := again.SharedSecret(ciphertext)
		if err != nil || !bytes.Equal(got, key) {
			t.Fatalf("shared keys differ: %v", err)
		}
		for _, i := range []int{0, 500, roundedBytes - 1, roundedBytes, CiphertextSize - 1} {
			bad := bytes.Clone(ciphertext)
			bad[i] ^= 1
			first, err := dk.Decapsulate(bad)
			second, _ := dk.Decapsulate(bad)
			if err != nil || bytes.Equal(first, key) || !bytes.Equal(first, second) {
				t.Errorf("altered byte %d: %x, %v", i, first, err)
			}
		}
	}
}

func TestInverseOfZero(t *testing.T) {
	var zero, out small
	if inverse3(&out, &zero) == 0 {
		t.Error("zero was inverted")
	}
}

func TestSampling(t *testing.T) {
	for range 20 {
		var f, g small
		randomShort(&f)
		randomSmall(&g)
		weight := 0
		for i := range f {
			if f[i] < -1 || f[i] > 1 || g[i] < -1 || g[i] > 1 {
				t.Fatal("coefficient out of range")
			}
			if f[i] != 0 {
				weight++
			}
		}
		if weight != w {
			t.Fatalf("weight %d", weight)
		}
	}
}

func TestSort(t *testing.T) {
	for _, n := range []int{2, 3, 7, 64, 65, p} {
		r := random32()
		x := slices.Clone(r[:n])
		if n == 65 {
			x[0], x[1], x[2] = 1<<32-1, 0, 1<<31
		}
		want := slices.Clone(x)
		slices.Sort(want)
		sortWords(x)
		if !slices.Equal(x, want) {
			t.Errorf("%d words not sorted", n)
		}
	}
}

func TestReductions(t *testing.T) {
	for x := int32(-1 << 21); x <= 1<<21; x++ {
		a, b := int32(modq(x)), int32(mod3(x))
		if a < -q12 || a > q12 || (x-a)%q != 0 || b < -1 || b > 1 || (x-b)%3 != 0 {
			t.Fatalf("%d: %d mod q, %d mod 3", x, a, b)
		}
	}
	for _, x := range []int32{1<<25 - 1, -(1<<25 - 1)} {
		if a := int32(modq(x)); (x-a)%q != 0 || a < -q12 || a > q12 {
			t.Errorf("%d: %d", x, a)
		}
	}
}

func FuzzNewDecapsulationKey(f *testing.F) {
	v := kats(f)[0]
	f.Add(unhex(v.Sk), unhex(v.Ct))
	f.Add(make([]byte, DecapsulationKeySize), make([]byte, CiphertextSize))
	f.Add([]byte{}, []byte{})
	f.Fuzz(func(t *testing.T, sk, ciphertext []byte) {
		dk, err := NewDecapsulationKey(sk)
		if err != nil {
			return
		}
		if !bytes.Equal(dk.Bytes(), sk) {
			t.Fatal("accepted key does not encode back")
		}
		key, err := dk.Decapsulate(ciphertext)
		if (err == nil) != (len(ciphertext) == CiphertextSize) || err == nil && len(key) != SharedKeySize {
			t.Fatal(len(key), err)
		}
	})
}

func FuzzNewEncapsulationKey(f *testing.F) {
	f.Add(unhex(kats(f)[0].Pk))
	f.Add(bytes.Repeat([]byte{0xff}, EncapsulationKeySize))
	f.Fuzz(func(t *testing.T, pk []byte) {
		ek, err := NewEncapsulationKey(pk)
		if (err == nil) != (len(pk) == EncapsulationKeySize) {
			t.Fatal(err)
		}
		if err == nil {
			ek.Encapsulate()
		}
	})
}
