package mlkem_test

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/mlkem"
)

var _ onecrypto.KeyAgreer = (*mlkem.DecapsulationKey)(nil)

type hexBytes []byte

func (h *hexBytes) UnmarshalText(t []byte) error {
	v, err := hex.DecodeString(string(t))
	*h = v
	return err
}

type vector struct {
	TcID                    int
	D, Z, M, K, C           hexBytes
	EK, DK, Seed            hexBytes
	TestPassed              *bool
	Result, Comment, Reason string
}

type group struct {
	ParameterSet, Function, KeyFormat string
	Tests                             []vector
}

var sets = []*mlkem.Parameters{mlkem.MLKEM512(), mlkem.MLKEM768(), mlkem.MLKEM1024()}

func load(t testing.TB, name string) []group {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var f struct{ TestGroups []group }
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.TestGroups) == 0 {
		t.Fatal("no test groups in " + name)
	}
	return f.TestGroups
}

func params(t testing.TB, name string) *mlkem.Parameters {
	t.Helper()
	for _, p := range sets {
		if p.String() == name {
			return p
		}
	}
	t.Fatal("unknown parameter set " + name)
	return nil
}

func expanded(t *testing.T, p *mlkem.Parameters, dk []byte) *mlkem.DecapsulationKey {
	t.Helper()
	k, err := mlkem.NewDecapsulationKeyFromExpanded(p, dk)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func decaps(t *testing.T, dk *mlkem.DecapsulationKey, c, want []byte, id int) {
	t.Helper()
	got, err := dk.Decapsulate(c)
	if err != nil || !bytes.Equal(got, want) {
		t.Errorf("%s test %d: wrong shared key (error %v)", dk.Parameters(), id, err)
	}
}

func TestACVPKeyGen(t *testing.T) {
	for _, g := range load(t, "acvp-keygen.json") {
		p := params(t, g.ParameterSet)
		for _, v := range g.Tests {
			dk, err := mlkem.NewDecapsulationKey(p, append(v.D, v.Z...))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(dk.EncapsulationKey().Bytes(), v.EK) || !bytes.Equal(dk.Expanded(), v.DK) {
				t.Errorf("%s test %d: wrong key", p, v.TcID)
			}
		}
	}
}

func TestACVPEncapDecap(t *testing.T) {
	for _, file := range []string{"acvp-encapdecap.json", "acvp-encapdecap-tr1.json"} {
		for _, g := range load(t, file) {
			p := params(t, g.ParameterSet)
			for _, v := range g.Tests {
				switch g.Function {
				case "encapsulation":
					ek, err := mlkem.NewEncapsulationKey(p, v.EK)
					if err != nil {
						t.Fatal(err)
					}
					k, c, err := ek.EncapsulateDerandomized(v.M)
					if err != nil || !bytes.Equal(k, v.K) || !bytes.Equal(c, v.C) {
						t.Errorf("%s test %d: wrong encapsulation (error %v)", p, v.TcID, err)
					}
					decaps(t, expanded(t, p, v.DK), v.C, v.K, v.TcID)
				case "decapsulation":
					if g.KeyFormat == "seed" {
						dk, err := mlkem.NewDecapsulationKey(p, append(v.D, v.Z...))
						if err != nil {
							t.Fatal(err)
						}
						decaps(t, dk, v.C, v.K, v.TcID)
					} else {
						decaps(t, expanded(t, p, v.DK), v.C, v.K, v.TcID)
					}
				case "encapsulationKeyCheck":
					_, err := mlkem.NewEncapsulationKey(p, v.EK)
					if (err == nil) != *v.TestPassed {
						t.Errorf("%s test %d (%s): %v", p, v.TcID, v.Reason, err)
					}
				case "decapsulationKeyCheck":
					_, err := mlkem.NewDecapsulationKeyFromExpanded(p, v.DK)
					if (err == nil) != *v.TestPassed || err != nil && !errors.Is(err, onecrypto.ErrFormat) {
						t.Errorf("%s test %d (%s): %v", p, v.TcID, v.Reason, err)
					}
				default:
					t.Fatal("unknown function " + g.Function)
				}
			}
		}
	}
}

func TestWycheproof(t *testing.T) {
	for _, p := range sets {
		size := strings.TrimPrefix(p.String(), "ML-KEM-")
		for _, g := range load(t, "wycheproof-mlkem_"+size+".json") {
			for _, v := range g.Tests {
				dk, err := mlkem.NewDecapsulationKey(p, v.Seed)
				var k []byte
				if err == nil {
					k, err = dk.Decapsulate(v.C)
				}
				switch {
				case v.Result == "invalid" && err == nil:
					t.Errorf("%s test %d (%s): accepted", p, v.TcID, v.Comment)
				case v.Result != "invalid" && (err != nil || !bytes.Equal(k, v.K) || !bytes.Equal(dk.EncapsulationKey().Bytes(), v.EK)):
					t.Errorf("%s test %d (%s): %v", p, v.TcID, v.Comment, err)
				}
			}
		}
		for _, g := range load(t, "wycheproof-mlkem_"+size+"_encaps.json") {
			for _, v := range g.Tests {
				ek, err := mlkem.NewEncapsulationKey(p, v.EK)
				if (err == nil) != (v.Result != "invalid") {
					t.Errorf("%s encaps test %d (%s): %v", p, v.TcID, v.Comment, err)
					continue
				}
				if err != nil {
					continue
				}
				k, c, err := ek.EncapsulateDerandomized(v.M)
				if err != nil || !bytes.Equal(k, v.K) || !bytes.Equal(c, v.C) {
					t.Errorf("%s encaps test %d: wrong result (error %v)", p, v.TcID, err)
				}
			}
		}
		for _, g := range load(t, "wycheproof-mlkem_"+size+"_semi_expanded_decaps.json") {
			for _, v := range g.Tests {
				dk, err := mlkem.NewDecapsulationKeyFromExpanded(p, v.DK)
				var k []byte
				if err == nil {
					k, err = dk.Decapsulate(v.C)
				}
				switch {
				case v.Result == "invalid" && !errors.Is(err, onecrypto.ErrFormat):
					t.Errorf("%s decaps test %d (%s): %v", p, v.TcID, v.Comment, err)
				case v.Result != "invalid" && (err != nil || !bytes.Equal(k, v.K)):
					t.Errorf("%s decaps test %d (%s): %v", p, v.TcID, v.Comment, err)
				}
			}
		}
	}
}

// cctv reads the "name = hex" lines of a CCTV file.
func cctv(t *testing.T, name string) map[string]hexBytes {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]hexBytes{}
	for _, line := range strings.Split(string(raw), "\n") {
		if key, value, ok := strings.Cut(line, " = "); ok {
			b, err := hex.DecodeString(value)
			if err != nil {
				t.Fatal(err)
			}
			out[key] = b
		}
	}
	return out
}

func TestCCTV(t *testing.T) {
	for _, p := range sets {
		size := strings.TrimPrefix(p.String(), "ML-KEM-")
		for _, kind := range []string{"strcmp", "unluckysample"} {
			v := cctv(t, "cctv-"+kind+"-"+size+".txt")
			decaps(t, expanded(t, p, v["dk"]), v["c"], v["K"], 0)
			if ek := v["ek"]; ek != nil {
				k, err := mlkem.NewEncapsulationKey(p, ek)
				if err != nil {
					t.Fatal(err)
				}
				if v["m"] != nil {
					shared, c, err := k.EncapsulateDerandomized(v["m"])
					if err != nil || !bytes.Equal(shared, v["K"]) || !bytes.Equal(c, v["c"]) {
						t.Errorf("%s %s: wrong encapsulation", p, kind)
					}
				}
			}
		}

		f, err := os.Open("testdata/cctv-modulus-" + size + ".txt.gz")
		if err != nil {
			t.Fatal(err)
		}
		z, err := gzip.NewReader(f)
		if err != nil {
			t.Fatal(err)
		}
		lines := bufio.NewScanner(z)
		n := 0
		for ; lines.Scan(); n++ {
			ek, err := hex.DecodeString(lines.Text())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := mlkem.NewEncapsulationKey(p, ek); !errors.Is(err, onecrypto.ErrFormat) {
				t.Errorf("%s modulus line %d accepted", p, n+1)
			}
		}
		if lines.Err() != nil || n == 0 {
			t.Fatal("reading modulus vectors: " + strconv.Itoa(n))
		}
		f.Close()
	}
}

func TestRoundTripAndRejection(t *testing.T) {
	for _, p := range sets {
		dk, err := mlkem.GenerateKey(p)
		if err != nil {
			t.Fatal(err)
		}
		ek, err := mlkem.NewEncapsulationKey(p, dk.EncapsulationKey().Bytes())
		if err != nil {
			t.Fatal(err)
		}
		both, err := mlkem.NewDecapsulationKeyFromBoth(p, dk.Seed(), dk.Expanded())
		if err != nil {
			t.Fatal(err)
		}
		imported := expanded(t, p, dk.Expanded())
		if imported.Seed() != nil || !imported.Equal(dk) || !both.Equal(dk) || !ek.Equal(dk.Public()) {
			t.Errorf("%s: keys differ", p)
		}
		k, c := ek.Encapsulate()
		if len(c) != p.CiphertextSize() || len(k) != mlkem.SharedKeySize {
			t.Fatalf("%s: wrong sizes", p)
		}
		decaps(t, dk, c, k, 0)
		decaps(t, imported, c, k, 0)

		// The derandomized form interoperates with the ordinary decapsulation,
		// which for two of the sets is the standard library's.
		fixed, fc, err := ek.EncapsulateDerandomized(make([]byte, mlkem.MessageSize))
		if err != nil {
			t.Fatal(err)
		}
		decaps(t, dk, fc, fixed, 0)

		// Implicit rejection: no error, another key, the same on both paths.
		for _, i := range []int{0, len(c) / 2, len(c) - 1} {
			bad := bytes.Clone(c)
			bad[i] ^= 1
			a, err1 := dk.Decapsulate(bad)
			b, err2 := imported.Decapsulate(bad)
			if err1 != nil || err2 != nil || bytes.Equal(a, k) || !bytes.Equal(a, b) {
				t.Errorf("%s: implicit rejection at byte %d", p, i)
			}
		}
		for _, n := range []int{0, len(c) - 1, len(c) + 1} {
			bad := append(bytes.Clone(c), 0)[:n]
			if _, err := dk.SharedSecret(bad); !errors.Is(err, onecrypto.ErrFormat) {
				t.Errorf("%s: ciphertext of %d bytes: %v", p, n, err)
			}
		}
		wrong := dk.Expanded()
		wrong[0] ^= 1
		if _, err := mlkem.NewDecapsulationKeyFromBoth(p, dk.Seed(), wrong); !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("%s: mismatched seed and expanded key: %v", p, err)
		}
		if _, err := mlkem.NewDecapsulationKey(p, make([]byte, 63)); !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("%s: short seed: %v", p, err)
		}
		if _, _, err := ek.EncapsulateDerandomized(make([]byte, 33)); !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("%s: long message: %v", p, err)
		}
	}
	if _, err := mlkem.GenerateKey(nil); !errors.Is(err, onecrypto.ErrUnsupported) {
		t.Errorf("no parameters: %v", err)
	}
}

func FuzzKeys(f *testing.F) {
	for i, p := range sets {
		dk, err := mlkem.NewDecapsulationKey(p, make([]byte, mlkem.SeedSize))
		if err != nil {
			f.Fatal(err)
		}
		_, c := dk.EncapsulationKey().Encapsulate()
		f.Add(i, dk.EncapsulationKey().Bytes(), dk.Expanded(), c)
	}
	f.Fuzz(func(t *testing.T, set int, encoded, private, ciphertext []byte) {
		p := sets[uint(set)%3]
		if ek, err := mlkem.NewEncapsulationKey(p, encoded); err == nil {
			if !bytes.Equal(ek.Bytes(), encoded) {
				t.Fatal("encapsulation key does not round trip")
			}
			ek.Encapsulate()
		}
		if dk, err := mlkem.NewDecapsulationKeyFromExpanded(p, private); err == nil {
			// Values of q or more in s are reduced, so only a second pass is
			// stable.
			again, err := mlkem.NewDecapsulationKeyFromExpanded(p, dk.Expanded())
			if err != nil {
				t.Fatal(err)
			}
			a, err1 := dk.Decapsulate(ciphertext)
			b, err2 := again.Decapsulate(ciphertext)
			if (err1 == nil) != (err2 == nil) || !bytes.Equal(a, b) {
				t.Fatal("expanded key does not round trip")
			}
		}
	})
}
