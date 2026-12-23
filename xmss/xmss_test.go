package xmss

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/lms"
)

type hexBytes []byte

func (h *hexBytes) UnmarshalText(text []byte) (err error) {
	*h, err = hex.DecodeString(string(text))
	return err
}

type vector struct {
	Name                          string
	PublicKey, Message, Signature hexBytes
}

func vectors(t testing.TB) []vector {
	t.Helper()
	b, err := os.ReadFile("testdata/botan.json")
	if err != nil {
		t.Fatal(err)
	}
	var v []vector
	if err := json.Unmarshal(b, &v); err != nil || len(v) == 0 {
		t.Fatal("no vectors", err)
	}
	return v
}

func TestVerifyVectors(t *testing.T) {
	for _, v := range vectors(t) {
		pub := PublicKey(v.PublicKey)
		if err := Verify(pub, v.Message, v.Signature); err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		tampered := func(what string, pub PublicKey, m, s []byte) {
			if err := Verify(pub, m, s); !errors.Is(err, errs.ErrTampered) {
				t.Errorf("%s %s: %v", v.Name, what, err)
			}
		}
		tampered("message", pub, append(bytes.Clone(v.Message), 0), v.Signature)
		step := len(v.Signature)/23 + 1
		for j := 0; j < len(v.Signature); j += step {
			bad := bytes.Clone(v.Signature)
			bad[j] ^= 1
			tampered(fmt.Sprint("flip ", j), pub, v.Message, bad)
			tampered(fmt.Sprint("cut ", j), pub, v.Message, v.Signature[:j])
		}
		tampered("extended", pub, v.Message, append(bytes.Clone(v.Signature), 0))
		for _, j := range []int{4, len(pub) - 1} {
			bad := bytes.Clone(pub)
			bad[j] ^= 1
			tampered("key", bad, v.Message, v.Signature)
		}
		if err := Verify(pub[:len(pub)-1], v.Message, v.Signature); !errors.Is(err, errs.ErrFormat) {
			t.Errorf("short key: %v", err)
		}
	}
	for _, pub := range [][]byte{{0, 0, 0, 0}, {0, 0, 0, 22}, {255, 255, 255, 255}} {
		if err := Verify(pub, nil, nil); !errors.Is(err, errs.ErrFormat) {
			t.Errorf("code %x: %v", pub, err)
		}
	}
}

// XMSS^MT signs across a change of lower tree, and its state rules are those
// of XMSS.
func TestMT(t *testing.T) {
	store := lms.NewVolatileStore(31)
	seeds := make([]byte, 24)
	k, err := NewMTPrivateKey(MT_SHA2_20_4_192, seeds, seeds, seeds, store)
	if err != nil {
		t.Fatal(err)
	}
	for want := range 2 {
		sig, err := k.Sign(nil, []byte("m"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if int(sig[2]) != 31+want {
			t.Fatalf("leaf %d", sig[2])
		}
		if err := VerifyMT(k.PublicKey(), []byte("m"), sig); err != nil {
			t.Fatal(err)
		}
		if err := Verify(PublicKey(k.PublicKey()), []byte("m"), sig); err == nil {
			t.Fatal("verified as XMSS")
		}
	}
	data, err := k.Export()
	if err != nil {
		t.Fatal(err)
	}
	other := lms.NewVolatileStore(0)
	again, err := ImportMTPrivateKey(data, other)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := again.Remaining(); err != nil || n != 1<<20-33 {
		t.Fatal(n, err)
	}
	if _, err := ImportPrivateKey(data, other); !errors.Is(err, errs.ErrFormat) {
		t.Fatalf("XMSS^MT export as XMSS: %v", err)
	}
	full, err := NewMTPrivateKey(MT_SHA2_20_4_192, seeds, seeds, seeds, lms.NewVolatileStore(1<<20))
	if err != nil {
		t.Fatal(err)
	}
	if sig, err := full.Sign(nil, nil, nil); sig != nil || !errors.Is(err, lms.ErrExhausted) {
		t.Fatalf("exhausted: %v", err)
	}
}

func TestBadKeys(t *testing.T) {
	b := make([]byte, 32)
	if _, err := NewPrivateKey(SHA2_10_256, b, b, b[:31], &lms.VolatileStore{}); !errors.Is(err, errs.ErrFormat) {
		t.Errorf("short seed: %v", err)
	}
	if _, err := NewPrivateKey(SHA2_10_256, b, b, b, nil); !errors.Is(err, lms.ErrState) {
		t.Errorf("no store: %v", err)
	}
	if _, err := GenerateKey(nil, 0, &lms.VolatileStore{}); !errors.Is(err, errs.ErrUnsupported) {
		t.Errorf("no set: %v", err)
	}
	if _, err := GenerateMTKey(nil, 57, &lms.VolatileStore{}); !errors.Is(err, errs.ErrUnsupported) {
		t.Errorf("unknown set: %v", err)
	}
}

func FuzzVerify(f *testing.F) {
	for _, v := range vectors(f) {
		f.Add([]byte(v.PublicKey), []byte(v.Message), []byte(v.Signature))
	}
	f.Fuzz(func(t *testing.T, pub, msg, sig []byte) {
		Verify(pub, msg, sig)
		VerifyMT(pub, msg, sig)
	})
}

func FuzzParseExport(f *testing.F) {
	f.Add(append([]byte(magicXMSS+"\x00\x00\x00\x01"), make([]byte, 104)...))
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, magic := range []string{magicXMSS, magicMT} {
			if e, err := parseExport(data, magic); err == nil && len(e.seed) < 24 {
				t.Fatal("accepted a bad export")
			}
		}
	})
}
