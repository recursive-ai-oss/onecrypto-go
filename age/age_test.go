package age

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/sshkey"
)

type vector struct {
	name       string
	fields     map[string]string
	identities []string
	file       []byte
}

func vectors(t testing.TB) []vector {
	paths, err := filepath.Glob("testdata/cctv/*")
	if err != nil || len(paths) == 0 {
		t.Fatal("no vectors", err)
	}
	var out []vector
	for _, p := range paths {
		data := read(t, p)
		head, body, _ := bytes.Cut(data, []byte("\n\n"))
		v := vector{name: filepath.Base(p), fields: map[string]string{}, file: body}
		for _, line := range strings.Split(string(head), "\n") {
			k, val, _ := strings.Cut(line, ": ")
			if k == "identity" {
				v.identities = append(v.identities, val)
			}
			v.fields[k] = val
		}
		if v.fields["compressed"] == "zlib" {
			z, err := zlib.NewReader(bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			if v.file, err = io.ReadAll(z); err != nil {
				t.Fatal(err)
			}
		}
		out = append(out, v)
	}
	return out
}

func read(t testing.TB, path string) []byte {
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func hash(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestVectors(t *testing.T) {
	want := map[string][]error{
		"no match": {errs.ErrWrongKey}, "HMAC failure": {errs.ErrTampered}, "header failure": {errs.ErrFormat},
		"armor failure": {errs.ErrFormat}, "payload failure": {errs.ErrTampered},
	}
	special := map[string][]error{
		"version_unsupported": {errs.ErrUnsupported}, "scrypt_uppercase": {errs.ErrWrongKey}, "scrypt_work_factor_23": {errs.ErrLimit},
	}
	for _, v := range vectors(t) {
		var ids []Identity
		for _, s := range v.identities {
			id, err := ParseIdentity(s)
			if err != nil {
				t.Fatal(v.name, err)
			}
			ids = append(ids, id)
		}
		if p, ok := v.fields["passphrase"]; ok {
			ids = append(ids, &Passphrase{Secret: []byte(p)})
		}
		if len(ids) == 0 {
			ids = append(ids, &Passphrase{Secret: []byte("none")})
		}
		var released bytes.Buffer
		r, err := NewReader(bytes.NewReader(v.file), ids...)
		if err == nil {
			_, err = released.ReadFrom(r)
		}
		expect := v.fields["expect"]
		if expect == "success" {
			if err != nil || hash(released.Bytes()) != v.fields["payload"] {
				t.Errorf("%s: %v", v.name, err)
			}
			continue
		}
		categories := want[expect]
		if s := special[v.name]; s != nil {
			categories = s
		}
		if expect == "no match" && v.fields["passphrase"] != "" && special[v.name] == nil {
			categories = []error{errs.ErrPassphrase}
		}
		if len(categories) == 0 || !errors.Is(err, categories[0]) {
			t.Errorf("%s (%s): error %v", v.name, expect, err)
		}
		if p := v.fields["payload"]; p != "" && hash(released.Bytes()) != p {
			t.Errorf("%s: released %d bytes, not what may be", v.name, released.Len())
		} else if p == "" && released.Len() != 0 {
			t.Errorf("%s: released %d bytes", v.name, released.Len())
		}
		if out, err := DecryptBytes(v.file, ids...); err == nil || out != nil {
			t.Errorf("%s: DecryptBytes returned data", v.name)
		}
	}
}

func TestRoundTrips(t *testing.T) {
	hybrid, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	x, err := GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	pass := &Passphrase{Secret: []byte("pw"), WorkFactor: 10}
	for _, tt := range []struct {
		r  Recipient
		id Identity
	}{{hybrid.Recipient(), hybrid}, {x.Recipient(), x}, {pass, pass}} {
		for _, n := range []int{0, 1, chunkSize - 1, chunkSize, chunkSize + 1, 2 * chunkSize, 2*chunkSize + 5} {
			for _, armor := range []bool{false, true} {
				data := bytes.Repeat([]byte{0x5a}, n)
				sealed, err := EncryptBytes(data, []Recipient{tt.r}, &EncryptOptions{Armor: armor})
				if err != nil {
					t.Fatal(err)
				}
				got, err := DecryptBytes(sealed, tt.id)
				if err != nil || !bytes.Equal(got, data) {
					t.Fatalf("%T %d armor=%v: %v", tt.r, n, armor, err)
				}
			}
		}
	}
	text, err := ParseIdentity(hybrid.Encode())
	if err != nil || text.Encode() != hybrid.Encode() {
		t.Fatal("identity does not survive its text form", err)
	}
}

// Every cut and every altered byte of a small file is refused.
func TestDamage(t *testing.T) {
	id, err := GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := EncryptBytes([]byte("a short message"), []Recipient{id.Recipient()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for n := range sealed {
		if out, err := DecryptBytes(sealed[:n], id); err == nil || out != nil {
			t.Fatalf("cut at %d accepted", n)
		}
		bad := bytes.Clone(sealed)
		bad[n] ^= 1
		if out, err := DecryptBytes(bad, id); err == nil || out != nil {
			t.Fatalf("altered byte %d accepted", n)
		}
	}
	if _, err := DecryptBytes(append(sealed, 0), id); !errors.Is(err, errs.ErrTampered) {
		t.Fatal("appended byte:", err)
	}
	other, _ := GenerateX25519Identity()
	if _, err := DecryptBytes(sealed, other); !errors.Is(err, ErrNoMatch) || !errors.Is(err, errs.ErrWrongKey) {
		t.Fatal("wrong identity:", err)
	}
}

func TestRecipientRules(t *testing.T) {
	hybrid, _ := GenerateIdentity()
	x, _ := GenerateX25519Identity()
	pass := &Passphrase{Secret: []byte("pw"), WorkFactor: 10}
	for name, to := range map[string][]Recipient{
		"none": nil, "mixed": {hybrid.Recipient(), x.Recipient()},
		"passphrase and key": {pass, x.Recipient()}, "two passphrases": {pass, pass},
	} {
		if _, err := EncryptBytes(nil, to, nil); err == nil {
			t.Error(name, "accepted")
		}
	}
	sealed, err := EncryptBytes(nil, []Recipient{&Passphrase{Secret: []byte("pw"), WorkFactor: 11}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptBytes(sealed, &Passphrase{Secret: []byte("pw"), MaxWorkFactor: 10}); !errors.Is(err, errs.ErrLimit) {
		t.Error("work factor above the limit:", err)
	}
	if _, err := DecryptBytes(sealed, &Passphrase{Secret: []byte("no")}); !errors.Is(err, errs.ErrPassphrase) {
		t.Error("wrong passphrase:", err)
	}
}

// Files made by the age tool for SSH keys made by ssh-keygen.
func TestSSH(t *testing.T) {
	for _, name := range []string{"ed25519", "ed25519-encrypted", "rsa"} {
		key, err := sshkey.ParsePrivateKey(read(t, "testdata/age-ssh-"+name+".key"), []byte("open sesame"), policy.Limits{})
		if err != nil {
			t.Fatal(name, err)
		}
		id, err := NewSSHIdentity(key.Key)
		if err != nil {
			t.Fatal(name, err)
		}
		got, err := DecryptBytes(read(t, "testdata/age-ssh-"+name+".age"), id)
		if err != nil || !strings.HasPrefix(hash(got), "da1d9c5b") {
			t.Fatal(name, err)
		}
		sealed, err := EncryptBytes(got, []Recipient{id.Recipient()}, nil)
		if err != nil {
			t.Fatal(name, err)
		}
		if again, err := DecryptBytes(sealed, id); err != nil || !bytes.Equal(again, got) {
			t.Fatal(name, err)
		}
		sealed[len(sealed)-1] ^= 1
		if _, err := DecryptBytes(sealed, id); !errors.Is(err, errs.ErrTampered) {
			t.Fatal(name, err)
		}
	}
}

// A line longer than any identity gives an error of a known category.
func TestParseIdentitiesLongInput(t *testing.T) {
	for _, c := range []struct {
		n    int
		want error
	}{{100_000, errs.ErrFormat}, {4_000_000, errs.ErrLimit}} {
		if _, err := ParseIdentities(strings.NewReader("# created\n" + strings.Repeat("A", c.n))); !errors.Is(err, c.want) {
			t.Errorf("%d: %v", c.n, err)
		}
	}
	// Carriage returns count towards the size: nothing is silently cut off.
	if _, err := ParseIdentities(strings.NewReader(strings.Repeat("#\r\n", 1<<20))); !errors.Is(err, errs.ErrLimit) {
		t.Error(err)
	}
}

func FuzzReader(f *testing.F) {
	var ids []Identity
	for _, v := range vectors(f) {
		if len(v.file) < 4096 {
			f.Add(v.file)
		}
		for _, s := range v.identities {
			if id, err := ParseIdentity(s); err == nil && len(ids) < 2 {
				ids = append(ids, id)
			}
		}
	}
	ids = append(ids, &Passphrase{Secret: []byte("password"), MaxWorkFactor: 10})
	f.Fuzz(func(t *testing.T, data []byte) {
		if r, err := NewReader(bytes.NewReader(data), ids...); err == nil {
			io.Copy(io.Discard, r)
		}
		if s, err := ReadHeader(bytes.NewReader(data)); err == nil {
			if _, err := marshalHeader(s); err != nil && !errors.Is(err, errs.ErrLimit) {
				t.Fatal("an accepted header does not marshal:", err)
			}
		}
	})
}

func FuzzKeys(f *testing.F) {
	id, _ := GenerateX25519Identity()
	f.Add(id.Encode())
	f.Add("# comment\n" + id.Encode() + "\n")
	f.Fuzz(func(t *testing.T, s string) {
		if r, err := ParseRecipient(s); err == nil {
			if text, ok := r.(interface{ String() string }); ok && !strings.EqualFold(text.String(), s) {
				t.Fatalf("%q reads back as %q", s, text.String())
			}
		}
		if i, err := ParseIdentity(s); err == nil && !strings.EqualFold(i.Encode(), s) {
			t.Fatal("identity changed")
		}
		ParseIdentities(strings.NewReader(s))
	})
}
