package cms

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestWycheproofPSS(t *testing.T) {
	hashes := map[string]crypto.Hash{
		"SHA-1": crypto.SHA1, "SHA-224": crypto.SHA224, "SHA-256": crypto.SHA256,
		"SHA-384": crypto.SHA384, "SHA-512": crypto.SHA512,
	}
	files, err := filepath.Glob("testdata/wycheproof/rsa_pss_*.json")
	if err != nil || len(files) == 0 {
		t.Fatal("no vectors", err)
	}
	ran := 0
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var v struct {
			TestGroups []struct {
				PublicKeyDer, Sha, Mgf, MgfSha string
				SLen                           int
				Tests                          []struct {
					TcId             int
					Msg, Sig, Result string
				}
			}
		}
		if err := json.Unmarshal(data, &v); err != nil {
			t.Fatal(file, err)
		}
		for _, g := range v.TestGroups {
			hash, ok := hashes[g.Sha]
			mgf, okMGF := hashes[g.MgfSha]
			if !ok || !okMGF || g.Mgf != "MGF1" {
				continue // a hash or mask function the package does not read
			}
			spki, _ := hex.DecodeString(g.PublicKeyDer)
			key, err := x509.ParsePKIXPublicKey(spki)
			if err != nil {
				t.Fatal(file, err)
			}
			for _, c := range g.Tests {
				msg, _ := hex.DecodeString(c.Msg)
				sig, _ := hex.DecodeString(c.Sig)
				h := hash.New()
				h.Write(msg)
				got := verifyPSS(key.(*rsa.PublicKey), hash, mgf, g.SLen, h.Sum(nil), sig)
				ran++
				if c.Result != "acceptable" && got != (c.Result == "valid") {
					t.Errorf("%s case %d: accepted %v, want %s", file, c.TcId, got, c.Result)
				}
			}
		}
	}
	t.Log(ran, "cases")
}

// Signatures of crypto/rsa check for every modulus length modulo eight, where
// the number of unused bits changes.
func TestPSSModulusLengths(t *testing.T) {
	digest := make([]byte, 32)
	for bits := 1024; bits < 1033; bits++ {
		key, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := rsa.SignPSS(rand.Reader, key, crypto.SHA256, digest, &rsa.PSSOptions{SaltLength: 20})
		if err != nil {
			t.Fatal(err)
		}
		if !verifyPSS(&key.PublicKey, crypto.SHA256, crypto.SHA256, 20, digest, sig) {
			t.Error(bits, "bits: not accepted")
		}
		if verifyPSS(&key.PublicKey, crypto.SHA256, crypto.SHA256, 19, digest, sig) {
			t.Error(bits, "bits: wrong salt length accepted")
		}
	}
}

func FuzzPSSParameters(f *testing.F) {
	f.Add([]byte{0x30, 0})
	f.Add([]byte{0x30, 5, 0xa2, 3, 2, 1, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		s, e := pssParameters(data)
		if e == nil && (s.salt < 0 || !s.hash.Available() || !s.mgf.Available()) {
			t.Fatalf("accepted %+v", s)
		}
	})
}
