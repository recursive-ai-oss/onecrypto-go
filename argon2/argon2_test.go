package argon2

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/internal/errs"
)

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	if s == "-" {
		return nil
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// RFC 9106 5.1 to 5.3.
func TestRFC9106(t *testing.T) {
	p := Params{
		Passes: 3, Memory: 32, Lanes: 4,
		Secret: bytes.Repeat([]byte{3}, 8),
		Data:   bytes.Repeat([]byte{4}, 12),
	}
	password, salt := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 16)
	for _, v := range []struct {
		mode Mode
		tag  string
	}{
		{D, "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb"},
		{I, "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8"},
		{ID, "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"},
	} {
		p.Mode = v.mode
		got, err := Key(password, salt, p, 32)
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(got) != v.tag {
			t.Errorf("%v: got %x", v.mode, got)
		}
	}
}

func lines(t *testing.T, path string) [][]string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out [][]string
	s := bufio.NewScanner(f)
	s.Buffer(nil, 1<<20)
	for s.Scan() {
		if l := s.Text(); l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, strings.Fields(l))
		}
	}
	if err := s.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestOpenSSLVectors(t *testing.T) {
	modes := map[string]Mode{"argon2id": ID, "argon2i": I, "argon2d": D}
	cases := lines(t, "testdata/openssl.txt")
	if len(cases) != 48 {
		t.Fatalf("%d cases", len(cases))
	}
	// One processor and several must give the same tags.
	for _, procs := range []int{1, 4} {
		defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(procs))
		for n, c := range cases {
			num := func(i int) uint32 {
				v, err := strconv.ParseUint(c[i], 10, 32)
				if err != nil {
					t.Fatal(err)
				}
				return uint32(v)
			}
			p := Params{
				Mode: modes[c[0]], Passes: num(1), Memory: num(2), Lanes: num(3),
				Secret: unhex(t, c[6]), Data: unhex(t, c[7]),
			}
			want := unhex(t, c[8])
			got, err := Key(unhex(t, c[4]), unhex(t, c[5]), p, len(want))
			if err != nil {
				t.Fatalf("case %d: %v", n, err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("case %d (%s t=%d m=%d p=%d), %d procs: wrong tag", n, c[0], p.Passes, p.Memory, p.Lanes, procs)
			}
		}
	}
}

// A file encrypted by another program opens with the derived key.
func TestLibreOfficeSample(t *testing.T) {
	v := map[string][]byte{}
	for _, l := range lines(t, "testdata/libreoffice-argon2id.txt") {
		v[l[0]] = unhex(t, l[1])
	}
	start := sha256.Sum256([]byte("secret123"))
	key, err := Key(start[:], v["salt"], Params{Passes: 3, Memory: 65536, Lanes: 4}, 32)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gcm.Open(nil, v["package"][:12], v["package"][12:], nil); err != nil {
		t.Fatal(err)
	}
}

func TestInvalidParams(t *testing.T) {
	good := Params{Passes: 1, Memory: 64, Lanes: 2}
	for name, c := range map[string]struct {
		edit   func(*Params)
		keyLen int
	}{
		"mode":            {func(p *Params) { p.Mode = D + 1 }, 32},
		"no passes":       {func(p *Params) { p.Passes = 0 }, 32},
		"no lanes":        {func(p *Params) { p.Lanes = 0 }, 32},
		"too many lanes":  {func(p *Params) { p.Lanes = 1 << 24 }, 32},
		"memory per lane": {func(p *Params) { p.Memory = 15 }, 32},
		"no memory":       {func(p *Params) { p.Memory = 0 }, 32},
		"key too short":   {func(*Params) {}, 3},
		"key zero":        {func(*Params) {}, 0},
		"key negative":    {func(*Params) {}, -1},
	} {
		p := good
		c.edit(&p)
		out, err := Key(nil, nil, p, c.keyLen)
		if !errors.Is(err, ErrParams) || errors.Is(err, ErrLimit) || !errors.Is(err, errs.ErrFormat) || out != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Key(nil, nil, good, 4); err != nil {
		t.Errorf("empty password and salt: %v", err)
	}
}

func TestLimits(t *testing.T) {
	for name, c := range map[string]struct {
		l      Limits
		p      Params
		keyLen int
		want   LimitError
	}{
		"default passes": {Limits{}, Params{Passes: 65, Memory: 8, Lanes: 1}, 32, LimitError{ID, "passes", 65, 64}},
		"default memory": {Limits{}, Params{Passes: 1, Memory: 1<<21 + 1, Lanes: 1}, 32, LimitError{ID, "memory", 1<<21 + 1, 1 << 21}},
		"huge memory":    {Limits{}, Params{Passes: 1, Memory: math.MaxUint32, Lanes: 1}, 32, LimitError{ID, "memory", math.MaxUint32, 1 << 21}},
		"default lanes":  {Limits{}, Params{Passes: 1, Memory: 1024, Lanes: 65}, 32, LimitError{ID, "lanes", 65, 64}},
		"default length": {Limits{}, Params{Passes: 1, Memory: 8, Lanes: 1}, 1025, LimitError{ID, "key length", 1025, 1024}},
		"lowered passes": {Limits{MaxPasses: 2}, Params{Passes: 3, Memory: 8, Lanes: 1}, 32, LimitError{ID, "passes", 3, 2}},
		"lowered memory": {Limits{MaxMemory: 32}, Params{Passes: 1, Memory: 33, Lanes: 1}, 32, LimitError{ID, "memory", 33, 32}},
		"lowered lanes":  {Limits{MaxLanes: 1}, Params{Passes: 1, Memory: 16, Lanes: 2}, 32, LimitError{ID, "lanes", 2, 1}},
		"lowered length": {Limits{MaxKeyLen: 16}, Params{Passes: 1, Memory: 8, Lanes: 1}, 17, LimitError{ID, "key length", 17, 16}},
	} {
		out, err := c.l.Key(nil, nil, c.p, c.keyLen)
		var le *LimitError
		if !errors.Is(err, ErrLimit) || errors.Is(err, ErrParams) || !errors.Is(err, errs.ErrLimit) || !errors.As(err, &le) || *le != c.want || out != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	raised := Limits{MaxPasses: 65, MaxLanes: 65, MaxKeyLen: 2000}
	if _, err := raised.Key(nil, nil, Params{Passes: 65, Memory: 520, Lanes: 65}, 2000); err != nil {
		t.Errorf("raised limits: %v", err)
	}
}

func FuzzKey(f *testing.F) {
	f.Add([]byte("password"), []byte("somesalt"), []byte(nil), []byte(nil), uint8(0), uint32(1), uint32(64), uint32(2), 32)
	f.Add([]byte(nil), []byte(nil), []byte("k"), []byte("x"), uint8(2), uint32(2), uint32(1027), uint32(5), 100)
	f.Add([]byte("p"), []byte("s"), []byte(nil), []byte(nil), uint8(9), uint32(0), uint32(math.MaxUint32), uint32(math.MaxUint32), -1)
	l := Limits{MaxPasses: 3, MaxMemory: 1100, MaxLanes: 8, MaxKeyLen: 200}
	f.Fuzz(func(t *testing.T, password, salt, secret, data []byte, mode uint8, passes, memory, lanes uint32, keyLen int) {
		p := Params{Mode: Mode(mode), Passes: passes, Memory: memory, Lanes: lanes, Secret: secret, Data: data}
		got, err := l.Key(password, salt, p, keyLen)
		if err != nil {
			if got != nil || !errors.Is(err, ErrParams) && !errors.Is(err, ErrLimit) {
				t.Fatalf("unexpected result: %v", err)
			}
			return
		}
		if len(got) != keyLen {
			t.Fatalf("%d bytes, want %d", len(got), keyLen)
		}
		again, err := l.Key(password, salt, p, keyLen)
		if err != nil || !bytes.Equal(got, again) {
			t.Fatal("derivation is not deterministic")
		}
	})
}

func ExampleKey() {
	password := []byte("password")
	salt := []byte("somesaltsomesalt") // use 16 random bytes for new data

	key, err := Key(password, salt, Params{Passes: 3, Memory: 64 << 10, Lanes: 4}, 16)
	if err != nil {
		panic(err)
	}
	fmt.Printf("%x\n", key)
	// Output: 739ca00980b99a534895feb13df22e0e
}

func ExampleLimits_Key() {
	// Parameters read from a file, held to what this program expects.
	limits := Limits{MaxMemory: 256 << 10, MaxPasses: 8}
	_, err := limits.Key([]byte("password"), []byte("salt from the file"),
		Params{Passes: 1, Memory: 4 << 20, Lanes: 4}, 32)
	fmt.Println(errors.Is(err, ErrLimit))
	fmt.Println(err)
	// Output:
	// true
	// argon2id: memory 4194304 exceeds the limit of 262144
}
