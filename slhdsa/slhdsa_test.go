package slhdsa

import (
	"bytes"
	"compress/gzip"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/internal/errs"
)

type hexBytes []byte

func (h *hexBytes) UnmarshalText(text []byte) (err error) {
	*h, err = hex.DecodeString(string(text))
	return err
}

type vector struct {
	Set, HashAlg, Reason                                                   string
	Seed, SK, PK, Message, Context, Randomness, Signature, SignatureSHA256 hexBytes
	Valid                                                                  bool
}

func vectors(t *testing.T, name string) []vector {
	t.Helper()
	f, err := os.Open("testdata/acvp-" + name + ".json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var v []vector
	if err := json.NewDecoder(z).Decode(&v); err != nil {
		t.Fatal(err)
	}
	if len(v) == 0 {
		t.Fatal("no vectors")
	}
	return v
}

func setNamed(t *testing.T, name string) ParameterSet {
	t.Helper()
	for s := SHA2_128s; s <= SHAKE_256f; s++ {
		if s.String() == name {
			return s
		}
	}
	t.Fatal("no parameter set " + name)
	return 0
}

// message returns what Sign and Verify take for an ACVP case.
func message(v vector) ([]byte, *Options) {
	o := &Options{Context: string(v.Context)}
	if v.HashAlg == "none" {
		return v.Message, o
	}
	name := strings.NewReplacer("SHA2-", "SHA", "-", "").Replace(v.HashAlg)
	names := []string{"", "SHA224", "SHA256", "SHA384", "SHA512", "SHA512/224", "SHA512/256",
		"SHA3224", "SHA3256", "SHA3384", "SHA3512", "SHAKE128", "SHAKE256"}
	for i, n := range names {
		if n == name {
			o.PreHash = PreHash(i)
		}
	}
	return o.PreHash.Digest(v.Message), o
}

func TestKeyGenVectors(t *testing.T) {
	for _, v := range vectors(t, "keygen") {
		set := setNamed(t, v.Set)
		k, err := NewPrivateKey(set, v.Seed)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(k.Bytes(), v.SK) || !bytes.Equal(k.PublicKey().Bytes(), v.PK) {
			t.Errorf("%s: wrong key", v.Set)
		}
		if _, err := ParsePrivateKey(set, v.SK); err != nil {
			t.Errorf("%s: %v", v.Set, err)
		}
	}
}

func TestSignVectors(t *testing.T) {
	for _, v := range vectors(t, "siggen") {
		t.Run(v.Set+"/"+v.HashAlg+fmt.Sprint(len(v.Randomness)), func(t *testing.T) {
			t.Parallel()
			k, err := ParsePrivateKey(setNamed(t, v.Set), v.SK)
			if err != nil {
				t.Fatal(err)
			}
			m, o := message(v)
			o.Deterministic = len(v.Randomness) == 0
			sig, err := k.Sign(bytes.NewReader(v.Randomness), m, o)
			if err != nil {
				t.Fatal(err)
			}
			if sum := sha256.Sum256(sig); !bytes.Equal(sum[:], v.SignatureSHA256) {
				t.Fatal("wrong signature")
			}
			if err := Verify(k.PublicKey(), m, sig, o); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestVerifyVectors(t *testing.T) {
	for i, v := range vectors(t, "sigver") {
		set := setNamed(t, v.Set)
		pk, err := NewPublicKey(set, v.PK)
		if err != nil {
			t.Fatal(err)
		}
		m, o := message(v)
		err = Verify(pk, m, v.Signature, o)
		if v.Valid && err != nil || !v.Valid && !errors.Is(err, errs.ErrTampered) {
			t.Errorf("case %d %s (%s): %v", i, v.Set, v.Reason, err)
		}
	}
}

func TestRejects(t *testing.T) {
	k, err := NewPrivateKey(SHA2_128f, make([]byte, SHA2_128f.SeedSize()))
	if err != nil {
		t.Fatal(err)
	}
	other, err := GenerateKey(SHA2_128f)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("message")
	sig, err := k.Sign(nil, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	again, err := k.Sign(nil, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(sig, again) {
		t.Error("hedged signing repeated a signature")
	}
	pk := k.PublicKey()
	tampered := func(name string, key *PublicKey, m, s []byte, o *Options) {
		t.Helper()
		if err := Verify(key, m, s, o); !errors.Is(err, errs.ErrTampered) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A bit in R, in the FORS part and in the hypertree part.
	for _, i := range []int{0, 16, 4000, len(sig) - 1} {
		bad := bytes.Clone(sig)
		bad[i] ^= 1
		tampered(fmt.Sprint("flip ", i), pk, msg, bad, nil)
	}
	tampered("truncated", pk, msg, sig[:len(sig)-1], nil)
	tampered("extended", pk, msg, append(bytes.Clone(sig), 0), nil)
	tampered("empty", pk, msg, nil, nil)
	tampered("message", pk, []byte("massage"), sig, nil)
	tampered("key", other.PublicKey(), msg, sig, nil)
	tampered("context", pk, msg, sig, &Options{Context: "c"})
	tampered("pre-hash", pk, PreHashSHA256.Digest(msg), sig, &Options{PreHash: PreHashSHA256})

	long := &Options{Context: strings.Repeat("c", 256)}
	if _, err := k.Sign(nil, msg, long); !errors.Is(err, errs.ErrFormat) {
		t.Errorf("long context: %v", err)
	}
	if _, err := k.Sign(nil, msg, crypto.SHA256); !errors.Is(err, errs.ErrFormat) {
		t.Errorf("message as digest: %v", err)
	}
	if _, err := k.Sign(nil, msg, crypto.SHA1); !errors.Is(err, errs.ErrUnsupported) {
		t.Errorf("SHA-1: %v", err)
	}
	if _, err := NewPublicKey(SHA2_128f, make([]byte, 31)); !errors.Is(err, errs.ErrFormat) {
		t.Errorf("short public key: %v", err)
	}
	if _, err := NewPublicKey(0, nil); !errors.Is(err, errs.ErrUnsupported) {
		t.Errorf("no set: %v", err)
	}
	broken := k.Bytes()
	broken[len(broken)-1] ^= 1
	if _, err := ParsePrivateKey(SHA2_128f, broken); !errors.Is(err, errs.ErrFormat) {
		t.Errorf("inconsistent private key: %v", err)
	}
	if _, err := ParsePrivateKey(SHA2_128f, broken[1:]); !errors.Is(err, errs.ErrFormat) {
		t.Errorf("short private key: %v", err)
	}
	for _, s := range []string{fmt.Sprint(k), fmt.Sprintf("%#v", *k), fmt.Sprintf("%x", k)} {
		if strings.Contains(s, hex.EncodeToString(k.Bytes()[48:])) {
			t.Error("formatting shows the key")
		}
	}
}

func FuzzVerify(f *testing.F) {
	for i := range uint8(13) {
		f.Add(i, []byte("key"), []byte("message"), []byte("signature"), "", uint8(0))
	}
	f.Add(uint8(SHA2_128s), make([]byte, 32), []byte("m"), make([]byte, SHA2_128s.SignatureSize()), "ctx", uint8(0))
	f.Fuzz(func(t *testing.T, set uint8, key, msg, sig []byte, context string, pre uint8) {
		pk, err := NewPublicKey(ParameterSet(set), key)
		if err != nil {
			return
		}
		if Verify(pk, msg, sig, &Options{Context: context, PreHash: PreHash(pre)}) == nil {
			t.Fatal("fuzzed input verified")
		}
	})
}
