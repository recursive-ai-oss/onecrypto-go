package scrypt_test

import (
	"bufio"
	"encoding/hex"
	"errors"
	"math"
	"os"
	"strconv"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/scrypt"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.TrimPrefix(s, "-"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRFC7914(t *testing.T) {
	f, err := os.Open("testdata/rfc7914.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	count := 0
	for s := bufio.NewScanner(f); s.Scan(); {
		if strings.HasPrefix(s.Text(), "#") {
			continue
		}
		v := strings.Fields(s.Text())
		count++
		var p scrypt.Params
		p.N, _ = strconv.Atoi(v[2])
		p.R, _ = strconv.Atoi(v[3])
		p.P, _ = strconv.Atoi(v[4])
		if p.N == 1<<20 && testing.Short() {
			continue // 1 GiB
		}
		got, err := scrypt.Key(unhex(t, v[0]), unhex(t, v[1]), p, 64)
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(got) != v[5] {
			t.Errorf("N=%d r=%d p=%d: %x", p.N, p.R, p.P, got)
		}
	}
	if count != 4 {
		t.Fatalf("%d vectors", count)
	}
}

func TestParams(t *testing.T) {
	for _, c := range []struct {
		p   scrypt.Params
		n   int
		err error
	}{
		{scrypt.Params{N: 0, R: 1, P: 1}, 32, scrypt.ErrParams},
		{scrypt.Params{N: 1, R: 1, P: 1}, 32, scrypt.ErrParams},
		{scrypt.Params{N: 3, R: 1, P: 1}, 32, scrypt.ErrParams},
		{scrypt.Params{N: -16, R: 1, P: 1}, 32, scrypt.ErrParams},
		{scrypt.Params{N: 16, R: 0, P: 1}, 32, scrypt.ErrParams},
		{scrypt.Params{N: 16, R: 1, P: 0}, 32, scrypt.ErrParams},
		{scrypt.Params{N: 16, R: -1, P: -1}, 32, scrypt.ErrParams},
		{scrypt.Params{N: 1 << 16, R: 1, P: 1}, 32, scrypt.ErrParams},
		{scrypt.Params{N: 16, R: 1 << 15, P: 1 << 15}, 32, scrypt.ErrParams},
		{scrypt.Params{N: 16, R: math.MaxInt, P: math.MaxInt}, 32, scrypt.ErrParams},
		{scrypt.Params{N: 16, R: 1, P: 1}, 0, scrypt.ErrParams},
		{scrypt.Params{N: 16, R: 1, P: 1}, -1, scrypt.ErrParams},
		{scrypt.Params{N: 16, R: 1, P: 1}, 1025, scrypt.ErrLimit},
		{scrypt.Params{N: 1 << 30, R: 8, P: 1}, 32, scrypt.ErrLimit},
		{scrypt.Params{N: 1 << 14, R: 8, P: 1 << 26}, 32, scrypt.ErrLimit},
		{scrypt.Params{N: 1 << 22, R: 8, P: 1}, 32, scrypt.ErrLimit}, // 4 GiB
		{scrypt.Params{N: 2, R: 1 << 24, P: 1}, 32, scrypt.ErrLimit},
		{scrypt.Params{N: 1 << (strconv.IntSize - 2), R: 8, P: 1}, 32, scrypt.ErrLimit},
	} {
		key, err := scrypt.Key([]byte("p"), []byte("s"), c.p, c.n)
		if key != nil || !errors.Is(err, c.err) {
			t.Errorf("%+v length %d: %v", c.p, c.n, err)
		}
	}
	if _, err := (scrypt.Limits{MaxWork: 8192}).Key(nil, nil, scrypt.Params{N: 2048, R: 8, P: 1}, 32); !errors.Is(err, onecrypto.ErrLimit) {
		t.Errorf("caller's work limit: %v", err)
	}
	var le *scrypt.LimitError
	_, err := (scrypt.Limits{MaxMemory: 64}).Key(nil, nil, scrypt.Params{N: 1024, R: 1, P: 1}, 32)
	if !errors.As(err, &le) || le.Param != "memory" || le.Max != 64 {
		t.Errorf("caller's memory limit: %v", err)
	}
}
