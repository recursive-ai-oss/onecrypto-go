package legacy_test

import (
	"crypto/dsa" //lint:ignore SA1019 the keys this package reads are of this type
	"crypto/sha256"
	"errors"
	"math/big"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/internal/wycheproof"
	"recursiveai.org/go/onecrypto/legacy"
)

type dsaFile struct {
	TestGroups []struct {
		PublicKey struct{ P, Q, G, Y wycheproof.Hex } `json:"publicKey"`
		Tests     []struct {
			ID     int            `json:"tcId"`
			Msg    wycheproof.Hex `json:"msg"`
			Sig    wycheproof.Hex `json:"sig"`
			Result string         `json:"result"`
		} `json:"tests"`
	} `json:"testGroups"`
}

func number(b []byte) *big.Int { return new(big.Int).SetBytes(b) }

func TestDSAWycheproof(t *testing.T) {
	var file dsaFile
	wycheproof.Load(t, "testdata/dsa_2048_256_sha256_test.json", &file)
	ran := 0
	for _, g := range file.TestGroups {
		k := g.PublicKey
		pub := &dsa.PublicKey{Parameters: dsa.Parameters{P: number(k.P), Q: number(k.Q), G: number(k.G)}, Y: number(k.Y)}
		for _, v := range g.Tests {
			ran++
			digest := sha256.Sum256(v.Msg)
			err := legacy.VerifyDSAASN1(pub, digest[:], v.Sig)
			switch {
			case v.Result == "valid" && err != nil:
				t.Errorf("tcId %d: %v", v.ID, err)
			case v.Result == "invalid" && err == nil:
				t.Errorf("tcId %d: accepted", v.ID)
			case err != nil && !errors.Is(err, onecrypto.ErrTampered) && !errors.Is(err, onecrypto.ErrFormat):
				t.Errorf("tcId %d: uncategorized: %v", v.ID, err)
			}
		}
	}
	if ran == 0 {
		t.Fatal("no vectors")
	}
}

func TestDSAKeys(t *testing.T) {
	var file dsaFile
	wycheproof.Load(t, "testdata/dsa_2048_256_sha256_test.json", &file)
	k := file.TestGroups[0].PublicKey
	good := dsa.PublicKey{Parameters: dsa.Parameters{P: number(k.P), Q: number(k.Q), G: number(k.G)}, Y: number(k.Y)}
	digest := make([]byte, 32)
	one := big.NewInt(1)
	for name, change := range map[string]func(*dsa.PublicKey){
		"no p":       func(p *dsa.PublicKey) { p.P = nil },
		"negative p": func(p *dsa.PublicKey) { p.P = new(big.Int).Neg(p.P) },
		"even p":     func(p *dsa.PublicKey) { p.P = new(big.Int).Add(p.P, one) },
		"huge p":     func(p *dsa.PublicKey) { p.P = new(big.Int).SetBit(p.P, 100000, 1) },
		"short q":    func(p *dsa.PublicKey) { p.Q = big.NewInt(11) },
		"g = 1":      func(p *dsa.PublicKey) { p.G = one },
		"y = 1":      func(p *dsa.PublicKey) { p.Y = one },
		"y = p":      func(p *dsa.PublicKey) { p.Y = p.P },
	} {
		pub := good
		change(&pub)
		if err := legacy.VerifyDSA(&pub, digest, one, one); !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := legacy.VerifyDSA(nil, digest, one, one); !errors.Is(err, onecrypto.ErrFormat) {
		t.Errorf("no key: %v", err)
	}
	if err := legacy.VerifyDSA(&good, digest[:19], one, one); !errors.Is(err, onecrypto.ErrFormat) {
		t.Errorf("short digest: %v", err)
	}
	for _, r := range []*big.Int{nil, new(big.Int), big.NewInt(-1), good.Q, one} {
		if err := legacy.VerifyDSA(&good, digest, r, one); !errors.Is(err, onecrypto.ErrTampered) {
			t.Errorf("r = %v: %v", r, err)
		}
	}
}

func FuzzVerifyDSAASN1(f *testing.F) {
	var file dsaFile
	wycheproof.Load(f, "testdata/dsa_2048_256_sha256_test.json", &file)
	g := file.TestGroups[0]
	for _, v := range g.Tests[:40] {
		f.Add([]byte(v.Sig))
	}
	k := g.PublicKey
	pub := &dsa.PublicKey{Parameters: dsa.Parameters{P: number(k.P), Q: number(k.Q), G: number(k.G)}, Y: number(k.Y)}
	digest := sha256.Sum256(g.Tests[0].Msg)
	f.Fuzz(func(t *testing.T, sig []byte) {
		err := legacy.VerifyDSAASN1(pub, digest[:], sig)
		if err != nil && !errors.Is(err, onecrypto.ErrTampered) && !errors.Is(err, onecrypto.ErrFormat) {
			t.Fatalf("uncategorized: %v", err)
		}
	})
}
