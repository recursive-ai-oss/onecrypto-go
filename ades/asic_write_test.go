package ades_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/ades"
)

// refusedFor checks for a format error that names the file.
func refusedFor(t *testing.T, what string, err error, file string) {
	t.Helper()
	if !errors.Is(err, onecrypto.ErrFormat) || !strings.Contains(err.Error(), `"`+file+`"`) {
		t.Error(what, err)
	}
}

func named(names ...string) []ades.ASiCFile {
	var files []ades.ASiCFile
	for _, n := range names {
		files = append(files, ades.ASiCFile{Name: n, Data: []byte(n)})
	}
	return files
}

// noStamp fails the test if a time-stamp is asked for.
type noStamp struct{ t *testing.T }

func (n noStamp) Timestamp(context.Context, crypto.Hash, []byte) ([]byte, error) {
	n.t.Error("a time-stamp was asked for")
	return nil, errors.New("not wanted")
}

func TestNewASiCRefusesWhatIsNotRead(t *testing.T) {
	for what, c := range map[string]struct {
		names []string
		fault string
	}{
		"file below a file":         {[]string{"a", "a/b"}, "a"},
		"the same, other case":      {[]string{"A/b", "a"}, "a"},
		"names differ in case":      {[]string{"a.txt", "A.TXT"}, "A.TXT"},
		"the same name":             {[]string{"a", "a"}, "a"},
		"version suffix":            {[]string{"a;1"}, "a;1"},
		"semicolon at the end":      {[]string{"d;/a"}, "d;/a"},
		"folder":                    {[]string{"d/"}, "d/"},
		"empty part":                {[]string{"d//a"}, "d//a"},
		"parent":                    {[]string{"../a"}, "../a"},
		"mimetype in other letters": {[]string{"MimeType"}, "MimeType"},
		"below mimetype":            {[]string{"mimetype/a"}, "mimetype/a"},
		"the folder of signatures":  {[]string{"meta-inf"}, "meta-inf"},
		"in it":                     {[]string{"Meta-Inf/signature001.p7s"}, "Meta-Inf/signature001.p7s"},
	} {
		_, err := ades.NewASiC(ades.ASiCExtended, named(c.names...))
		refusedFor(t, what, err, c.fault)
	}
	if _, err := ades.NewASiC(0, named("a;1.txt", "a.txt.d/b", "a.txt-", "a.txt")); err != nil {
		t.Error(err)
	}
	_, err := ades.NewASiCManifest("META-INF/signature001.p7s", "", named("a", "a/b"), 0, "")
	refusedFor(t, "manifest, below", err, "a")
	_, err = ades.NewASiCManifest("META-INF/signature001.p7s", "", named("a", "A"), 0, "")
	refusedFor(t, "manifest, case", err, "A")
}

// noise is content that does not compress.
func noise(n int) []byte {
	var out []byte
	sum := sha256.Sum256(nil)
	for len(out) < n {
		sum = sha256.Sum256(sum[:])
		out = append(out, sum[:]...)
	}
	return out[:n]
}

// Content and names that would make the container look like another format are
// refused: incompressible octets are written as they are, and a name lies where
// a tar header has its checksum.
func TestNewASiCRefusesOtherFormats(t *testing.T) {
	written := func(name string, data []byte) []byte {
		c, err := ades.NewASiC(0, []ades.ASiCFile{{Name: name, Data: data}})
		if err != nil {
			t.Fatal(err)
		}
		out, err := c.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	data := noise(40000)
	out := written("a.bin", data)
	// The octet of the content that is written at offset 32769: the content is
	// stored as it is, between a few block headers.
	at := bytes.Index(data, out[32769-32:32769])
	if at < 0 {
		t.Fatal("the content is not stored as it is")
	}
	for _, mark := range []string{"CD001", "BEA01"} {
		marked := bytes.Clone(data)
		copy(marked[at+32:], mark)
		_, err := ades.NewASiC(0, []ades.ASiCFile{{Name: "a.bin", Data: marked}})
		refusedFor(t, mark, err, "a.bin")
	}

	// The second local header starts at 69 and its name at 99.
	prefix, suffix := strings.Repeat("n", 148-99), ".bin"
	first := written(prefix+"xxxxxxxx"+suffix, data)
	sum := 0
	for i, c := range first[:512] {
		if i >= 148 && i < 156 {
			c = ' '
		}
		sum += int(c)
	}
	// The name is in the sum only outside the checksum field.
	name := prefix + fmt.Sprintf("%06o", sum) + "  " + suffix
	_, err := ades.NewASiC(0, []ades.ASiCFile{{Name: name, Data: data}})
	refusedFor(t, "tar", err, name)
}

func TestASiCSigningChecksFirst(t *testing.T) {
	p := newPKI(t)
	ctx := context.Background()
	for what, sign := range map[string]func(*ades.ASiC) error{
		"CAdES": func(a *ades.ASiC) error { return a.SignCAdES(ctx, nil, p.cms(), nil) },
		"XAdES": func(a *ades.ASiC) error { return a.SignXAdES(ctx, nil, p.signer, nil) },
		"time-stamp": func(a *ades.ASiC) error {
			return a.Timestamp(ctx, nil, &ades.AugmentOptions{Timestamper: noStamp{t}})
		},
		"write": func(a *ades.ASiC) error { _, err := a.Bytes(); return err },
	} {
		a := newContainer(t, twoFiles)
		a.Files = append(a.Files, ades.ASiCFile{Name: "A.TXT"})
		refusedFor(t, what, sign(a), "A.TXT")
		if len(a.Files) != 3 {
			t.Error(what, "the container was changed")
		}
	}

	// A file in the way of the signatures, as a container read without it
	// being refused may hold.
	a := newContainer(t, twoFiles)
	a.Files = append(a.Files, ades.ASiCFile{Name: "META-INF"})
	refusedFor(t, "META-INF as a file", a.SignCAdES(ctx, nil, p.cms(), nil), "META-INF")

	// A name taken in other letters is not used again.
	a = newContainer(t, twoFiles)
	a.Files = append(a.Files, ades.ASiCFile{Name: "META-INF/SIGNATURE001.P7S", Data: []byte("x")})
	if err := a.SignCAdES(ctx, nil, p.cms(), nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.File("META-INF/signature002.p7s"); !ok {
		t.Error("the signature has another name")
	}
	if data, err := a.Bytes(); err != nil {
		t.Error(err)
	} else if _, err := ades.ReadASiC(data, ades.ASiCLimits{}); err != nil {
		t.Error(err)
	}
}

// A file that deflates further than the reader allows is stored.
func TestASiCWritesWhatExpandsTooMuch(t *testing.T) {
	zeros := make([]byte, 4<<20)
	for _, name := range []string{"zeros.bin", "z\u00e9ros.bin"} {
		a := newContainer(t, []ades.ASiCFile{{Name: name, Data: zeros}, {Name: "b", Data: []byte("b")}})
		data, err := a.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		read, err := ades.ReadASiC(data, ades.ASiCLimits{})
		if err != nil {
			t.Fatal(err)
		}
		if got, ok := read.File(name); !ok || !bytes.Equal(got, zeros) {
			t.Error("the content changed")
		}
	}
}
