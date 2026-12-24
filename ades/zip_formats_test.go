package ades_test

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/ades"
)

const forged = "forged\n"

// tarPolyglot is a container whose first 512 octets are a tar header as well:
// the long name of an empty folder supplies the numbers and the checksum, and a
// stored entry holds the next member, another a.txt. spell formats the
// checksum, off is added to it.
func tarPolyglot(t testing.TB, withMimetype bool, spell string, signed bool, off int) []byte {
	var first []zipEntry
	nameAt := 30
	if withMimetype {
		first = []zipEntry{mimetype}
		nameAt += 30 + len(mimetype.name) + len(mimetype.data)
	}
	name := bytes.Repeat([]byte("0"), 256-nameAt)
	name[len(name)-1] = '/'
	put := func(at int, v string) { copy(name[at-nameAt:], v) }
	put(100, "0000644 0000000 0000000 ")
	put(124, "00000000000 00000000000 ")
	put(148, "        ")

	var member bytes.Buffer
	w := tar.NewWriter(&member)
	if err := w.WriteHeader(&tar.Header{Name: "a.txt", Mode: 0o644, Size: int64(len(forged)), Format: tar.FormatUSTAR}); err != nil {
		t.Fatal(err)
	}
	io.WriteString(w, forged)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	// The member starts at offset 512.
	payload := string(make([]byte, 512-(256+30+len("META-INF/x")))) + member.String()
	build := func() []byte {
		entries := append(first[:len(first):len(first)], zipEntry{name: string(name), attributes: 0x10},
			zipEntry{name: "META-INF/x", data: payload}, zipEntry{name: "a.txt", data: "one"})
		return zipFile("", entries...)
	}
	sum := off
	for _, c := range build()[:512] {
		if signed {
			sum += int(int8(c))
		} else {
			sum += int(c)
		}
	}
	put(148, fmt.Sprintf(spell, sum))
	return build()
}

// padded appends zeros up to the next multiple of 10240.
func padded(data []byte) []byte {
	return append(bytes.Clone(data), make([]byte, 10240-len(data)%10240)...)
}

// marked is a container with the octets of mark at offset at.
func marked(mark string, at int) []byte {
	content := make([]byte, 40000)
	// A local header is 30 octets and the name.
	start := 30 + len(mimetype.name) + len(mimetype.data) + 30 + len("a.bin")
	copy(content[at-start:], mark)
	return zipFile("", mimetype, zipEntry{name: "a.bin", data: string(content)})
}

func asicOddities(t testing.TB) (refused, read map[string][]byte) {
	a := zipEntry{name: "a.txt", data: "one"}
	add := func(more ...zipEntry) []byte { return zipFile("", append([]zipEntry{mimetype}, more...)...) }
	with := func(change func(*zipEntry)) []byte {
		e := a
		change(&e)
		return add(e)
	}
	folder := func(name string) zipEntry { return zipEntry{name: name, attributes: 0x10} }
	good := add(a)
	full := padded(good)
	nonZero := bytes.Clone(full)
	nonZero[len(good)+100] = 1
	refused = map[string][]byte{
		"tar":                    tarPolyglot(t, true, "%06o  ", false, 0),
		"tar, no mimetype":       tarPolyglot(t, false, "%06o  ", false, 0),
		"tar, spaces first":      tarPolyglot(t, true, "  %06o", false, 0),
		"tar, signed sum":        tarPolyglot(t, true, "%06o  ", true, 0),
		"tar, eight digits":      tarPolyglot(t, true, "%08o", false, 0),
		"iso 9660":               marked("CD001", 32769),
		"udf":                    marked("BEA01", 32769),
		"folder below file":      add(folder("a.txt/x/"), a),
		"folder below, after":    add(a, folder("a.txt/x/")),
		"folder below, case":     add(folder("A.TXT/x/"), a),
		"folder deep below":      add(a, zipEntry{name: "a.txt-"}, folder("a.txt/x/y/")),
		"below by an empty part": add(folder("sub//a.txt/"), zipEntry{name: "sub/a.txt"}),
		"below by a dot part":    add(folder("sub/./a.txt/"), zipEntry{name: "sub/a.txt"}),
		"file below file":        add(zipEntry{name: "a.txt/x"}, a),
		"volume label":           with(func(e *zipEntry) { e.attributes = 0x08 }),
		"version suffix":         add(a, zipEntry{name: "a.txt;1", data: forged}),
		"semicolon at the end":   add(a, zipEntry{name: "a.txt;", data: forged}),
		"version on a folder":    add(a, zipEntry{name: "d;12/b"}),
		"padding not zero":       nonZero,
		"padding short of block": full[:len(full)-1],
		"a whole block more":     append(bytes.Clone(full), make([]byte, 10240)...),
		"block without padding":  append(bytes.Clone(good), make([]byte, 10240)...),
	}
	for _, id := range []uint16{0x6c78, 0x756e, 0x000d} {
		field := string([]byte{byte(id), byte(id >> 8), 0, 0})
		refused[fmt.Sprintf("local extra %#x", id)] = with(func(e *zipEntry) { e.extra, e.onlyLocal = []byte(field), true })
		refused[fmt.Sprintf("directory extra %#x", id)] = with(func(e *zipEntry) { e.extra, e.onlyDir = []byte(field), true })
	}
	read = map[string][]byte{
		"plain":                  good,
		"tar, checksum wrong":    tarPolyglot(t, true, "%06o  ", false, 1),
		"mark one octet later":   marked("CD001", 32770),
		"mark one octet earlier": marked("BEA01", 32768),
		"folder beside file":     add(folder("a.txt.d/"), a),
		"file below folder":      add(folder("d/"), zipEntry{name: "d/a.txt"}),
		"semicolon inside":       add(zipEntry{name: "a;1.txt"}),
		"dos attributes":         with(func(e *zipEntry) { e.attributes = 0x21 }),
		"padding":                full,
		"padding after comment":  padded(zipFile("note", mimetype, a)),
	}
	return refused, read
}

// Containers that some program unpacks as something else, and their harmless
// neighbours.
func TestReadASiCOtherFormats(t *testing.T) {
	refused, read := asicOddities(t)
	for name, data := range refused {
		if _, err := ades.ReadASiC(data, ades.ASiCLimits{}); !errors.Is(err, onecrypto.ErrFormat) {
			t.Error(name, err)
		}
	}
	for name, data := range read {
		if _, err := ades.ReadASiC(data, ades.ASiCLimits{}); err != nil {
			t.Error(name, err)
		}
	}
	// The polyglot is a tar archive indeed, to another reader of the format.
	r := tar.NewReader(bytes.NewReader(tarPolyglot(t, true, "%06o  ", false, 0)))
	if _, err := r.Next(); err != nil {
		t.Fatal(err)
	}
	h, err := r.Next()
	if err != nil || h.Name != "a.txt" {
		t.Fatal(h, err)
	}
	if content, err := io.ReadAll(r); string(content) != forged || err != nil {
		t.Fatal(string(content), err)
	}
}
