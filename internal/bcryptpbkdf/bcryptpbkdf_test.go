package bcryptpbkdf

import (
	"bufio"
	"encoding/hex"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/internal/errs"
)

func TestVectors(t *testing.T) {
	f, err := os.Open("testdata/pyca.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	count := 0
	s := bufio.NewScanner(f)
	for s.Scan() {
		if strings.HasPrefix(s.Text(), "#") {
			continue
		}
		v := strings.Fields(s.Text())
		password, _ := hex.DecodeString(strings.TrimPrefix(v[0], "-"))
		salt, _ := hex.DecodeString(v[1])
		rounds, _ := strconv.Atoi(v[2])
		key, err := Limits{}.Key(password, salt, uint32(rounds), len(v[3])/2)
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(key) != v[3] {
			t.Errorf("vector %d differs", count)
		}
		count++
	}
	if s.Err() != nil || count < 10 {
		t.Fatalf("%d vectors, %v", count, s.Err())
	}
}

func TestInvalid(t *testing.T) {
	for _, c := range []struct {
		salt   string
		rounds uint32
		n      int
		err    error
	}{
		{"", 1, 32, errs.ErrFormat},
		{"s", 0, 32, errs.ErrFormat},
		{"s", 1, 0, errs.ErrFormat},
		{"s", 1, 1025, errs.ErrFormat},
		{"s", 4097, 32, errs.ErrLimit},
		{"s", 1<<32 - 1, 32, errs.ErrLimit},
	} {
		key, err := Limits{}.Key([]byte("p"), []byte(c.salt), c.rounds, c.n)
		if key != nil || !errors.Is(err, c.err) {
			t.Errorf("%+v: %v", c, err)
		}
	}
	if _, err := (Limits{}).Key(nil, []byte("s"), 1, 32); !errors.Is(err, errs.ErrFormat) {
		t.Errorf("empty password: %v", err)
	}
	if _, err := (Limits{MaxRounds: 3}).Key([]byte("p"), []byte("s"), 4, 32); !errors.Is(err, ErrLimit) {
		t.Errorf("caller's limit: %v", err)
	}
}
