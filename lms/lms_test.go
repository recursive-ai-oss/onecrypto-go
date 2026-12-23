package lms

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"recursiveai.org/go/onecrypto/internal/errs"
)

type hexBytes []byte

func (h *hexBytes) UnmarshalText(text []byte) (err error) {
	*h, err = hex.DecodeString(string(text))
	return err
}

func load(t testing.TB, name string, v any) {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}

var small = Params{SHA256_M32_H5, SHA256_N32_W8}

func newKey(t testing.TB, store Store) *PrivateKey {
	t.Helper()
	k, err := NewPrivateKey(small, make([]byte, 32), make([]byte, 16), store)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// leafOf is the leaf number at the start of an LMS signature.
func leafOf(sig []byte) int { return int(sig[3]) }

func TestKeyGenVectors(t *testing.T) {
	var file struct {
		TestGroups []struct {
			LMSMode, LMOTSMode string
			Tests              []struct{ Seed, I, PublicKey hexBytes }
		}
	}
	load(t, "LMS-keyGen-1.0.json", &file)
	for _, g := range file.TestGroups {
		for _, v := range g.Tests {
			p := Params{
				Type(uint32(v.PublicKey[3])), OTSType(uint32(v.PublicKey[7])),
			}
			k, err := NewPrivateKey(p, v.Seed, v.I, &VolatileStore{})
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(k.PublicKey(), v.PublicKey) {
				t.Fatalf("%s %s: wrong public key", g.LMSMode, g.LMOTSMode)
			}
		}
	}
}

func TestVerifyVectors(t *testing.T) {
	for _, name := range []string{"LMS-sigVer-1.0.json", "LMS-sigVer-SP800-208.json"} {
		var file struct {
			TestGroups []struct {
				PublicKey hexBytes
				Tests     []struct {
					TestPassed         bool
					Message, Signature hexBytes
					Reason             string
				}
			}
		}
		load(t, name, &file)
		for _, g := range file.TestGroups {
			for _, v := range g.Tests {
				err := Verify(PublicKey(g.PublicKey), v.Message, v.Signature)
				if v.TestPassed && err != nil || !v.TestPassed && !errors.Is(err, errs.ErrTampered) {
					t.Errorf("%s %s: %v", name, v.Reason, err)
				}
			}
		}
	}
}

func TestHSSVectors(t *testing.T) {
	for _, name := range []string{"rfc8554.json", "botan.json"} {
		var file []struct{ PublicKey, Message, Signature hexBytes }
		load(t, name, &file)
		if len(file) == 0 {
			t.Fatal("no vectors")
		}
		for i, v := range file {
			pub := HSSPublicKey(v.PublicKey)
			if err := VerifyHSS(pub, v.Message, v.Signature); err != nil {
				t.Fatalf("%s %d: %v", name, i, err)
			}
			tampered := func(what string, pub HSSPublicKey, m, s []byte) {
				if err := VerifyHSS(pub, m, s); !errors.Is(err, errs.ErrTampered) {
					t.Errorf("%s %d %s: %v", name, i, what, err)
				}
			}
			tampered("message", pub, append(bytes.Clone(v.Message), 0), v.Signature)
			step := len(v.Signature)/97 + 1
			for j := 0; j < len(v.Signature); j += step {
				bad := bytes.Clone(v.Signature)
				bad[j] ^= 1
				tampered(fmt.Sprint("flip ", j), pub, v.Message, bad)
				tampered(fmt.Sprint("cut ", j), pub, v.Message, v.Signature[:j])
			}
			tampered("extended", pub, v.Message, append(bytes.Clone(v.Signature), 0))
			root := bytes.Clone(pub)
			root[len(root)-1] ^= 1
			tampered("key", root, v.Message, v.Signature)
			if err := VerifyHSS(pub[:len(pub)-1], v.Message, v.Signature); !errors.Is(err, errs.ErrFormat) {
				t.Errorf("short key: %v", err)
			}
		}
	}
}

func TestBadKeys(t *testing.T) {
	for _, c := range []struct {
		params   Params
		seed, id int
		want     error
	}{
		{Params{SHA256_M32_H5, SHA256_N24_W8}, 32, 16, errs.ErrUnsupported},
		{Params{SHA256_M32_H5, SHAKE_N32_W8}, 32, 16, errs.ErrUnsupported},
		{Params{4, SHA256_N32_W8}, 32, 16, errs.ErrUnsupported},
		{Params{SHA256_M32_H5, 0}, 32, 16, errs.ErrUnsupported},
		{small, 31, 16, errs.ErrFormat},
		{small, 32, 15, errs.ErrFormat},
	} {
		if _, err := NewPrivateKey(c.params, make([]byte, c.seed), make([]byte, c.id), &VolatileStore{}); !errors.Is(err, c.want) {
			t.Errorf("%v: %v", c, err)
		}
	}
	if _, err := NewPrivateKey(small, make([]byte, 32), make([]byte, 16), nil); !errors.Is(err, ErrState) {
		t.Errorf("no store: %v", err)
	}
	deep := []Params{}
	for range 3 {
		deep = append(deep, Params{SHA256_M32_H25, SHA256_N32_W8})
	}
	if _, err := NewHSSPrivateKey(deep, make([]byte, 32), make([]byte, 16), &VolatileStore{}); !errors.Is(err, errs.ErrUnsupported) {
		t.Errorf("height 75: %v", err)
	}
	for _, n := range []int{0, 9} {
		if _, err := GenerateHSSKey(nil, make([]Params, n), &VolatileStore{}); !errors.Is(err, errs.ErrUnsupported) {
			t.Errorf("%d levels: %v", n, err)
		}
	}
}

// Every leaf signs once, in order, across the cached subtrees.
func TestEveryLeaf(t *testing.T) {
	k := newKey(t, &VolatileStore{})
	for i := range 32 {
		sig, err := k.Sign(nil, []byte("m"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if leafOf(sig) != i {
			t.Fatalf("leaf %d, want %d", leafOf(sig), i)
		}
		if err := Verify(k.PublicKey(), []byte("m"), sig); err != nil {
			t.Fatalf("leaf %d: %v", i, err)
		}
	}
	sig, err := k.Sign(nil, []byte("m"), nil)
	if sig != nil || !errors.Is(err, ErrExhausted) || !errors.Is(err, errs.ErrLimit) {
		t.Fatalf("exhausted key: %v", err)
	}
}

// failing is a caller's store that can break in each of the ways a real one
// can.
type failing struct {
	VolatileStore
	load, swap, refuse bool
	back               uint64
}

var errDisk = errors.New("disk")

func (f *failing) Load() ([32]byte, uint64, error) {
	if f.load {
		return [32]byte{}, 0, errDisk
	}
	owner, next, err := f.VolatileStore.Load()
	return owner, next - f.back, err
}

func (f *failing) CompareAndSwap(owner [32]byte, old, next uint64) (bool, error) {
	if f.refuse {
		return false, nil
	}
	ok, err := f.VolatileStore.CompareAndSwap(owner, old, next)
	if f.swap {
		// The write happened, but the store cannot say so.
		return ok, errDisk
	}
	return ok, err
}

func TestFailingStore(t *testing.T) {
	store := &failing{}
	k := newKey(t, store)
	sign := func() ([]byte, error) { return k.Sign(nil, []byte("m"), nil) }
	refused := func(what string) {
		t.Helper()
		sig, err := sign()
		if sig != nil || !errors.Is(err, ErrState) || !errors.Is(err, errs.ErrPolicy) {
			t.Fatalf("%s: signature %v, error %v", what, sig != nil, err)
		}
	}
	signs := func(leaf int) {
		t.Helper()
		sig, err := sign()
		if err != nil || leafOf(sig) != leaf {
			t.Fatalf("want leaf %d: %v", leaf, err)
		}
	}
	signs(0)
	store.load = true
	refused("load")
	store.load = false
	store.swap = true
	refused("swap")
	store.swap = false
	signs(2) // leaf 1 is lost, not used again
	store.back = 2
	refused("rolled back")
	store.back = 0
	store.refuse = true
	refused("never swaps")
}

func TestReservationAndImport(t *testing.T) {
	store := &VolatileStore{}
	k := newKey(t, store)
	k.SetReservation(4)
	sig, err := k.Sign(nil, []byte("m"), nil)
	if err != nil || leafOf(sig) != 0 {
		t.Fatal(err)
	}
	if _, next, _ := store.Load(); next != 4 {
		t.Fatalf("reserved %d", next)
	}
	if n, err := k.Remaining(); err != nil || n != 31 {
		t.Fatalf("remaining %d, %v", n, err)
	}
	second := newKey(t, store)
	sig, err = second.Sign(nil, []byte("m"), nil)
	if err != nil || leafOf(sig) != 4 {
		t.Fatalf("second key: leaf %d, %v", leafOf(sig), err)
	}
	data, err := k.Export()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []Store{store, &VolatileStore{}} {
		imported, err := ImportPrivateKey(data, s)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := imported.Sign(nil, []byte("m"), nil)
		if err != nil || leafOf(sig) != 5 {
			t.Fatalf("imported: leaf %d, %v", leafOf(sig), err)
		}
	}
	for n := range len(data) {
		if _, err := ImportPrivateKey(data[:n], &VolatileStore{}); !errors.Is(err, errs.ErrFormat) {
			t.Fatalf("cut to %d: %v", n, err)
		}
	}
	if _, err := ImportHSSPrivateKey(data, &VolatileStore{}); !errors.Is(err, errs.ErrFormat) {
		t.Fatalf("LMS export as HSS: %v", err)
	}
	beyond := bytes.Clone(data)
	beyond[len(beyond)-1] = 33
	if _, err := ImportPrivateKey(beyond, &VolatileStore{}); !errors.Is(err, errs.ErrFormat) {
		t.Fatalf("state beyond capacity: %v", err)
	}
	if s := fmt.Sprintf("%v %#v", k, *k); strings.Contains(s, "seed") {
		t.Errorf("formatting shows the key: %s", s)
	}
}

func TestForeignStore(t *testing.T) {
	store := &VolatileStore{}
	if _, err := newKey(t, store).Sign(nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	other, err := NewPrivateKey(Params{SHA256_M32_H5, SHA256_N32_W4}, make([]byte, 32), make([]byte, 16), store)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Sign(nil, nil, nil); !errors.Is(err, ErrState) {
		t.Fatalf("another key: %v", err)
	}
	// The same top tree with another level below numbers leaves differently.
	levels := []Params{small, small}
	shared := &VolatileStore{}
	for i, second := range []OTSType{SHA256_N32_W8, SHA256_N32_W4} {
		levels[1].OTS = second
		k, err := NewHSSPrivateKey(levels, make([]byte, 32), make([]byte, 16), shared)
		if err != nil {
			t.Fatal(err)
		}
		_, err = k.Sign(nil, nil, nil)
		if (i == 0) != (err == nil) {
			t.Fatalf("levels %d: %v", i, err)
		}
	}
}

func TestHSS(t *testing.T) {
	store := &VolatileStore{next: 31}
	levels := []Params{small, small}
	k, err := NewHSSPrivateKey(levels, make([]byte, 32), make([]byte, 16), store)
	if err != nil {
		t.Fatal(err)
	}
	var sigs [][]byte
	for range 3 {
		sig, err := k.Sign(nil, []byte("m"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyHSS(k.PublicKey(), []byte("m"), sig); err != nil {
			t.Fatal(err)
		}
		sigs = append(sigs, sig)
	}
	// The second and third signature share a lower tree, so the top leaf must
	// have signed it identically, also in a key made again.
	again, err := NewHSSPrivateKey(levels, make([]byte, 32), make([]byte, 16), store)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := again.Sign(nil, []byte("m"), nil)
	if err != nil {
		t.Fatal(err)
	}
	head := 4 + 1292 + 56
	if !bytes.Equal(sigs[1][:head], sigs[2][:head]) || !bytes.Equal(sigs[1][:head], sig[:head]) {
		t.Error("a top leaf signed two different things")
	}
	if bytes.Equal(sigs[0][:head], sigs[1][:head]) {
		t.Error("the lower tree did not change")
	}
}

func TestConcurrentFileStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	if _, err := OpenFileStore(path); !errors.Is(err, ErrState) {
		t.Fatalf("missing file: %v", err)
	}
	if _, err := CreateFileStore(path); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateFileStore(path); !errors.Is(err, ErrState) {
		t.Fatalf("created twice: %v", err)
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	seen := map[int]bool{}
	for range 8 {
		store, err := OpenFileStore(path)
		if err != nil {
			t.Fatal(err)
		}
		k := newKey(t, store)
		for range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range 2 {
					sig, err := k.Sign(nil, []byte("m"), nil)
					if err != nil {
						t.Error(err)
						return
					}
					mu.Lock()
					if seen[leafOf(sig)] {
						t.Errorf("leaf %d used twice", leafOf(sig))
					}
					seen[leafOf(sig)] = true
					mu.Unlock()
				}
			}()
		}
	}
	wg.Wait()
	if len(seen) != 32 {
		t.Fatalf("%d leaves", len(seen))
	}
}

func TestDamagedFileStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	store, err := CreateFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	k := newKey(t, store)
	if _, err := k.Sign(nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	write := func(b []byte) {
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// One damaged or missing copy leaves the value readable.
	for _, i := range []int{0, 45, 79, 80, 125, 159} {
		bad := bytes.Clone(good)
		bad[i] ^= 1
		write(bad)
		if _, next, err := store.Load(); err != nil || next != 1 {
			t.Fatalf("byte %d: %d, %v", i, next, err)
		}
	}
	for _, bad := range [][]byte{make([]byte, fileSize), nil, good[:79], append(bytes.Clone(good), 0)} {
		write(bad)
		if sig, err := k.Sign(nil, nil, nil); sig != nil || !errors.Is(err, ErrState) {
			t.Fatalf("%d bytes: %v", len(bad), err)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Sign(nil, nil, nil); !errors.Is(err, ErrState) {
		t.Fatalf("removed: %v", err)
	}
}

func FuzzVerify(f *testing.F) {
	var file []struct{ PublicKey, Message, Signature hexBytes }
	load(f, "rfc8554.json", &file)
	for _, v := range file {
		f.Add([]byte(v.PublicKey), []byte(v.Message), []byte(v.Signature))
		f.Add([]byte(v.PublicKey[4:]), []byte(v.Message), []byte(v.Signature[4:]))
	}
	f.Fuzz(func(t *testing.T, pub, msg, sig []byte) {
		Verify(pub, msg, sig)
		VerifyHSS(pub, msg, sig)
	})
}

// Only the parser: building the key of a parsed export can take hours.
func FuzzParseExport(f *testing.F) {
	data, err := newKey(f, &VolatileStore{}).Export()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(data)
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, magic := range []string{magicLMS, magicHSS} {
			e, err := parseExport(data, magic)
			if err == nil && (len(e.levels) == 0 || len(e.id) != 16) {
				t.Fatal("accepted a bad export")
			}
		}
	})
}

func FuzzStateFile(f *testing.F) {
	r := record([32]byte{1}, 7)
	f.Add(append(bytes.Clone(r), r...))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		path := filepath.Join(t.TempDir(), "state")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		(&FileStore{path}).Load()
	})
}
