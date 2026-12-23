package mldsa_test

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/mldsa"
)

var _ crypto.Signer = (*mldsa.PrivateKey)(nil)

type hexBytes []byte

func (h *hexBytes) UnmarshalText(t []byte) error {
	v, err := hex.DecodeString(string(t))
	*h = v
	return err
}

var sets = []*mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()}

func params(t testing.TB, name string) *mldsa.Parameters {
	t.Helper()
	for _, p := range sets {
		if p.String() == name {
			return p
		}
	}
	t.Fatal("unknown parameter set " + name)
	return nil
}

func load(t testing.TB, name string, v any) {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatal(err)
	}
}

type acvp struct {
	TestGroups []struct {
		ParameterSet, PreHash, SignatureInterface string
		Deterministic, ExternalMu                 bool
		Tests                                     []struct {
			TcID                 int
			Seed, PK, SK         hexBytes
			Message, Context, Mu hexBytes
			Rnd, Signature       hexBytes
			HashAlg, Reason      string
			TestPassed           bool
		}
	}
}

func preHash(t *testing.T, name string) mldsa.PreHash {
	t.Helper()
	for h := mldsa.PreHashSHA224; h <= mldsa.PreHashSHAKE256; h++ {
		if h.String() == name {
			return h
		}
	}
	t.Fatal("unknown hash " + name)
	return 0
}

func TestACVPKeyGen(t *testing.T) {
	var f acvp
	load(t, "acvp-keygen.json", &f)
	n := 0
	for _, g := range f.TestGroups {
		p := params(t, g.ParameterSet)
		for _, v := range g.Tests {
			n++
			sk, err := mldsa.NewPrivateKey(p, v.Seed)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(sk.PublicKey().Bytes(), v.PK) || !bytes.Equal(sk.Expanded(), v.SK) {
				t.Errorf("%s test %d: wrong key", p, v.TcID)
			}
		}
	}
	if n == 0 {
		t.Fatal("no vectors")
	}
}

func TestACVPSigGen(t *testing.T) {
	var f acvp
	load(t, "acvp-siggen.json", &f)
	n := 0
	for _, g := range f.TestGroups {
		p := params(t, g.ParameterSet)
		for _, v := range g.Tests {
			n++
			sk, err := mldsa.NewPrivateKeyFromExpanded(p, v.SK)
			if err != nil {
				t.Fatal(err)
			}
			o := &mldsa.Options{Context: string(v.Context), Deterministic: g.Deterministic}
			if !g.Deterministic {
				o.Rand = bytes.NewReader(v.Rnd)
			}
			message := []byte(v.Message)
			switch {
			case g.ExternalMu:
				message, o.Mu, o.Context = v.Mu, true, ""
			case g.PreHash == "preHash":
				o.PreHash = preHash(t, v.HashAlg)
				message = o.PreHash.Digest(v.Message)
			}
			sig, err := sk.Sign(nil, message, o)
			if err != nil || !bytes.Equal(sig, v.Signature) {
				t.Errorf("%s test %d: wrong signature (error %v)", p, v.TcID, err)
				continue
			}
			if err := mldsa.Verify(sk.PublicKey(), message, sig, o); err != nil {
				t.Errorf("%s test %d: %v", p, v.TcID, err)
			}
		}
	}
	if n == 0 {
		t.Fatal("no vectors")
	}
}

func TestACVPSigVer(t *testing.T) {
	var f acvp
	load(t, "acvp-sigver.json", &f)
	n := 0
	for _, g := range f.TestGroups {
		p := params(t, g.ParameterSet)
		for _, v := range g.Tests {
			n++
			pk, err := mldsa.NewPublicKey(p, v.PK)
			if err != nil {
				t.Fatal(err)
			}
			o := &mldsa.Options{Context: string(v.Context)}
			message := []byte(v.Message)
			switch {
			case g.ExternalMu:
				message, o.Mu, o.Context = v.Mu, true, ""
			case g.PreHash == "preHash":
				o.PreHash = preHash(t, v.HashAlg)
				message = o.PreHash.Digest(v.Message)
			}
			err = mldsa.Verify(pk, message, v.Signature, o)
			if (err == nil) != v.TestPassed || err != nil && !errors.Is(err, onecrypto.ErrTampered) {
				t.Errorf("%s test %d (%s): %v", p, v.TcID, v.Reason, err)
			}
		}
	}
	if n == 0 {
		t.Fatal("no vectors")
	}
}

type wycheproof struct {
	TestGroups []struct {
		PublicKey, PrivateKey, PrivateSeed hexBytes
		Tests                              []struct {
			TcID                   int
			Msg, Ctx, Mu, Rnd, Sig hexBytes
			Result, Comment        string
		}
	}
}

func TestWycheproofVerify(t *testing.T) {
	for _, p := range sets {
		var f wycheproof
		load(t, "wycheproof-mldsa_"+strings.TrimPrefix(p.String(), "ML-DSA-")+"_verify.json", &f)
		for _, g := range f.TestGroups {
			pk, keyErr := mldsa.NewPublicKey(p, g.PublicKey)
			for _, v := range g.Tests {
				err := keyErr
				if err == nil {
					err = mldsa.Verify(pk, v.Msg, v.Sig, &mldsa.Options{Context: string(v.Ctx)})
				}
				if (err == nil) != (v.Result != "invalid") {
					t.Errorf("%s test %d (%s): %v", p, v.TcID, v.Comment, err)
				}
			}
		}
	}
}

func TestWycheproofSign(t *testing.T) {
	for _, p := range sets {
		for _, form := range []string{"seed", "noseed"} {
			var f wycheproof
			load(t, "wycheproof-mldsa_"+strings.TrimPrefix(p.String(), "ML-DSA-")+"_sign_"+form+".json", &f)
			for _, g := range f.TestGroups {
				var sk *mldsa.PrivateKey
				var keyErr error
				if form == "seed" {
					sk, keyErr = mldsa.NewPrivateKey(p, g.PrivateSeed)
				} else {
					sk, keyErr = mldsa.NewPrivateKeyFromExpanded(p, g.PrivateKey)
				}
				for _, v := range g.Tests {
					o := &mldsa.Options{Context: string(v.Ctx), Deterministic: v.Rnd == nil}
					if v.Rnd != nil {
						o.Rand = bytes.NewReader(v.Rnd)
					}
					message := []byte(v.Msg)
					if v.Msg == nil {
						message, o.Mu = v.Mu, true
					}
					var sig []byte
					err := keyErr
					if err == nil {
						sig, err = sk.Sign(nil, message, o)
					}
					switch {
					case v.Result == "invalid" && !errors.Is(err, onecrypto.ErrFormat):
						t.Errorf("%s %s test %d (%s): %v", p, form, v.TcID, v.Comment, err)
					case v.Result != "invalid" && (err != nil || !bytes.Equal(sig, v.Sig)):
						t.Errorf("%s %s test %d (%s): wrong signature (error %v)", p, form, v.TcID, v.Comment, err)
					}
					if v.Result != "invalid" && v.Mu != nil && v.Msg != nil {
						mu, err := sk.PublicKey().Mu(v.Msg, &mldsa.Options{Context: string(v.Ctx)})
						if err != nil || !bytes.Equal(mu, v.Mu) {
							t.Errorf("%s %s test %d: wrong mu (error %v)", p, form, v.TcID, err)
						}
					}
				}
			}
		}
	}
}

func TestNegative(t *testing.T) {
	for _, p := range sets {
		sk, err := mldsa.GenerateKey(p)
		if err != nil {
			t.Fatal(err)
		}
		pk, err := mldsa.NewPublicKey(p, sk.PublicKey().Bytes())
		if err != nil {
			t.Fatal(err)
		}
		message := []byte("message")
		sig, err := sk.Sign(nil, message, crypto.Hash(0))
		if err != nil {
			t.Fatal(err)
		}
		if len(sig) != p.SignatureSize() || len(sk.Expanded()) != p.ExpandedKeySize() || len(pk.Bytes()) != p.PublicKeySize() {
			t.Fatalf("%s: wrong sizes", p)
		}
		if err := mldsa.Verify(pk, message, sig, nil); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if again, _ := sk.Sign(nil, message, nil); bytes.Equal(again, sig) {
			t.Errorf("%s: hedged signatures repeat", p)
		}
		tampered := func(what string, pk *mldsa.PublicKey, message, sig []byte, o *mldsa.Options) {
			if err := mldsa.Verify(pk, message, sig, o); !errors.Is(err, onecrypto.ErrTampered) {
				t.Errorf("%s: %s: %v", p, what, err)
			}
		}
		for i := 0; i < len(sig); i += 37 {
			bad := bytes.Clone(sig)
			bad[i] ^= 1
			tampered("flipped bit", pk, message, bad, nil)
		}
		for _, n := range []int{0, 1, len(sig) - 1, len(sig) + 1} {
			tampered("wrong length", pk, message, append(bytes.Clone(sig), 0)[:n], nil)
		}
		other, err := mldsa.GenerateKey(p)
		if err != nil {
			t.Fatal(err)
		}
		tampered("wrong key", other.PublicKey(), message, sig, nil)
		tampered("wrong message", pk, []byte("massage"), sig, nil)
		tampered("wrong context", pk, message, sig, &mldsa.Options{Context: "x"})
		tampered("pre-hash", pk, mldsa.PreHashSHA512.Digest(message), sig, &mldsa.Options{PreHash: mldsa.PreHashSHA512})

		long := strings.Repeat("x", 256)
		if _, err := sk.Sign(nil, message, &mldsa.Options{Context: long}); !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("%s: long context: %v", p, err)
		}
		if _, err := sk.Sign(nil, message, &mldsa.Options{PreHash: mldsa.PreHashSHA256}); !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("%s: not a digest: %v", p, err)
		}
		if _, err := sk.Sign(nil, message, crypto.SHA256); !errors.Is(err, onecrypto.ErrUnsupported) {
			t.Errorf("%s: hashed message: %v", p, err)
		}
		if _, err := sk.Sign(nil, message, &mldsa.Options{Mu: true}); !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("%s: short mu: %v", p, err)
		}

		both, err := mldsa.NewPrivateKeyFromBoth(p, sk.Seed(), sk.Expanded())
		if err != nil || !both.Equal(sk) {
			t.Errorf("%s: seed and expanded key: %v", p, err)
		}
		imported, err := mldsa.NewPrivateKeyFromExpanded(p, sk.Expanded())
		if err != nil || imported.Seed() != nil || !imported.Equal(sk) || !imported.PublicKey().Equal(pk) {
			t.Errorf("%s: expanded key: %v", p, err)
		}
		// rho, tr, s1 and t0. A changed K cannot be told from another key.
		for _, i := range []int{0, 64, 128, p.ExpandedKeySize() - 1} {
			bad := sk.Expanded()
			bad[i] ^= 1
			if _, err := mldsa.NewPrivateKeyFromExpanded(p, bad); !errors.Is(err, onecrypto.ErrFormat) {
				t.Errorf("%s: expanded key changed at %d: %v", p, i, err)
			}
			if _, err := mldsa.NewPrivateKeyFromBoth(p, sk.Seed(), bad); !errors.Is(err, onecrypto.ErrFormat) {
				t.Errorf("%s: mismatch at %d: %v", p, i, err)
			}
		}
		if _, err := mldsa.NewPublicKey(p, pk.Bytes()[1:]); !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("%s: short public key: %v", p, err)
		}
	}
	if _, err := mldsa.GenerateKey(nil); !errors.Is(err, onecrypto.ErrUnsupported) {
		t.Errorf("no parameters: %v", err)
	}
}

func FuzzVerify(f *testing.F) {
	keys := make([]*mldsa.PrivateKey, len(sets))
	for i, p := range sets {
		sk, err := mldsa.NewPrivateKey(p, make([]byte, mldsa.SeedSize))
		if err != nil {
			f.Fatal(err)
		}
		sig, err := sk.Sign(nil, nil, &mldsa.Options{Deterministic: true})
		if err != nil {
			f.Fatal(err)
		}
		keys[i] = sk
		f.Add(i, sk.PublicKey().Bytes(), sig)
	}
	f.Fuzz(func(t *testing.T, set int, public, sig []byte) {
		i := uint(set) % 3
		if err := mldsa.Verify(keys[i].PublicKey(), nil, sig, nil); err != nil && !errors.Is(err, onecrypto.ErrTampered) {
			t.Fatal(err)
		}
		if pk, err := mldsa.NewPublicKey(sets[i], public); err == nil {
			if !bytes.Equal(pk.Bytes(), public) {
				t.Fatal("public key does not round trip")
			}
			mldsa.Verify(pk, nil, sig, nil)
		}
	})
}

func FuzzExpandedKey(f *testing.F) {
	for i, p := range sets {
		sk, err := mldsa.NewPrivateKey(p, make([]byte, mldsa.SeedSize))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(i, sk.Expanded())
	}
	f.Fuzz(func(t *testing.T, set int, expanded []byte) {
		if sk, err := mldsa.NewPrivateKeyFromExpanded(sets[uint(set)%3], expanded); err == nil {
			if !bytes.Equal(sk.Expanded(), expanded) {
				t.Fatal("expanded key does not round trip")
			}
		}
	})
}
