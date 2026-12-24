package ades_test

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/ades"
)

// zipEntry is one entry of a ZIP file written by hand, with the ways it can
// lie about itself.
type zipEntry struct {
	name, data string
	localName  string // of the local header, when it differs
	flags      uint16
	extra      []byte
	gap        string // ahead of the local header
	localSize  int    // added to the size in the local header
	descriptor bool   // the checksum and sizes follow the data
	zeroLocal  bool   // and are zero in the local header
	unsigned   bool   // the data descriptor has no signature
	localCRC   uint32 // checksum in the local header ahead of a descriptor
	attributes uint32 // external attributes in the directory
	onlyLocal  bool   // the extra field is in the local header only
	onlyDir    bool   // or in the directory only
	empty      bool   // an empty deflated entry, whatever data says
	wide       bool   // the sizes in the data descriptor take eight octets
}

func zipFile(comment string, entries ...zipEntry) []byte {
	var out, directory []byte
	le := binary.LittleEndian
	for _, e := range entries {
		out = append(out, e.gap...)
		at := len(out)
		local := e.localName
		if local == "" {
			local = e.name
		}
		method, sum, full := zip.Store, crc32.ChecksumIEEE([]byte(e.data)), len(e.data)
		if e.empty {
			// The deflate stream of nothing.
			e.data, method, sum, full = "\x03\x00", zip.Deflate, 0, 0
		}
		fields := func(b []byte, packed, size int, name string, crc uint32) []byte {
			b = le.AppendUint16(b, 20)
			b = le.AppendUint16(b, e.flags)
			b = le.AppendUint16(b, method)
			b = le.AppendUint32(b, 0)
			if crc == 0 {
				crc = sum
			}
			b = le.AppendUint32(b, crc)
			b = le.AppendUint32(b, uint32(packed))
			b = le.AppendUint32(b, uint32(size))
			b = le.AppendUint16(b, uint16(len(name)))
			return b
		}
		localExtra, directoryExtra := e.extra, e.extra
		if e.onlyDir {
			localExtra = nil
		}
		if e.onlyLocal {
			directoryExtra = nil
		}
		if e.descriptor {
			e.flags |= 8
		}
		packed, size := len(e.data)+e.localSize, full+e.localSize
		if e.zeroLocal {
			packed, size = 0, 0
		}
		out = fields(le.AppendUint32(out, 0x04034b50), packed, size, local, e.localCRC)
		out = le.AppendUint16(out, uint16(len(localExtra)))
		out = append(append(append(out, local...), localExtra...), e.data...)
		if e.descriptor {
			if !e.unsigned {
				out = le.AppendUint32(out, 0x08074b50)
			}
			out = le.AppendUint32(out, sum)
			if e.wide {
				out = le.AppendUint64(le.AppendUint64(out, uint64(len(e.data))), uint64(full))
			} else {
				out = le.AppendUint32(le.AppendUint32(out, uint32(len(e.data))), uint32(full))
			}
		}
		directory = fields(le.AppendUint16(le.AppendUint32(directory, 0x02014b50), 20), len(e.data), full, e.name, 0)
		directory = le.AppendUint16(directory, uint16(len(directoryExtra)))
		// Comment length, disk and internal attributes, then the external ones.
		directory = append(directory, make([]byte, 6)...)
		directory = le.AppendUint32(directory, e.attributes)
		directory = le.AppendUint32(directory, uint32(at))
		directory = append(append(directory, e.name...), directoryExtra...)
	}
	at := len(out)
	out = append(out, directory...)
	out = le.AppendUint32(out, 0x06054b50)
	out = le.AppendUint32(out, 0)
	out = le.AppendUint16(out, uint16(len(entries)))
	out = le.AppendUint16(out, uint16(len(entries)))
	out = le.AppendUint32(out, uint32(len(directory)))
	out = le.AppendUint32(out, uint32(at))
	out = le.AppendUint16(out, uint16(len(comment)))
	return append(out, comment...)
}

var mimetype = zipEntry{name: "mimetype", data: "application/vnd.etsi.asic-e+zip"}

func TestReadASiCRefusals(t *testing.T) {
	a := zipEntry{name: "a.txt", data: "one"}
	if c, err := ades.ReadASiC(zipFile("note", mimetype, a), ades.ASiCLimits{}); err != nil || len(c.Files) != 2 || len(c.Findings) != 0 {
		t.Fatal(err)
	}
	with := func(change func(*zipEntry)) []byte {
		e := a
		change(&e)
		return zipFile("", mimetype, e)
	}
	good := zipFile("", mimetype, a)
	// A second end record inside the comment of the first.
	fake := zipFile(string(zipFile("")), mimetype, a)
	for name, c := range map[string]struct {
		data     []byte
		category error
	}{
		"not a ZIP":             {[]byte("junk"), onecrypto.ErrFormat},
		"empty":                 {nil, onecrypto.ErrFormat},
		"truncated":             {good[:len(good)-1], onecrypto.ErrFormat},
		"followed by data":      {append(bytes.Clone(good), 0), onecrypto.ErrFormat},
		"data ahead":            {append([]byte("#!"), good...), onecrypto.ErrFormat},
		"record in comment":     {fake, onecrypto.ErrFormat},
		"same name":             {zipFile("", mimetype, a, a), onecrypto.ErrFormat},
		"same name, other case": {zipFile("", mimetype, a, zipEntry{name: "A.TXT"}), onecrypto.ErrFormat},
		"parent directory":      {with(func(e *zipEntry) { e.name = "../a" }), onecrypto.ErrFormat},
		"absolute":              {with(func(e *zipEntry) { e.name = "/a" }), onecrypto.ErrFormat},
		"backslash":             {with(func(e *zipEntry) { e.name = `a\b` }), onecrypto.ErrFormat},
		"local name differs":    {with(func(e *zipEntry) { e.localName = "b.txt" }), onecrypto.ErrFormat},
		"local size differs":    {with(func(e *zipEntry) { e.localSize = 1 }), onecrypto.ErrFormat},
		"gap":                   {with(func(e *zipEntry) { e.gap = "hidden" }), onecrypto.ErrFormat},
		"second name":           {with(func(e *zipEntry) { e.extra = []byte{0x75, 0x70, 0, 0} }), onecrypto.ErrFormat},
		"short data descriptor": {with(func(e *zipEntry) { e.flags = 8 }), onecrypto.ErrFormat},
		"encrypted":             {with(func(e *zipEntry) { e.flags = 1 }), onecrypto.ErrUnsupported},
		"other mimetype":        {zipFile("", zipEntry{name: "mimetype", data: "text/plain"}, a), onecrypto.ErrFormat},
	} {
		if _, err := ades.ReadASiC(c.data, ades.ASiCLimits{}); !errors.Is(err, c.category) {
			t.Error(name, err)
		}
	}
	for name, limits := range map[string]ades.ASiCLimits{
		"entries":  {Entries: 1},
		"entry":    {EntryBytes: 2},
		"total":    {TotalBytes: 32},
		"name":     {NameLength: 3},
		"metadata": {MetadataBytes: 3},
	} {
		if _, err := ades.ReadASiC(good, limits); !errors.Is(err, onecrypto.ErrLimit) {
			t.Error(name, err)
		}
	}
}

// Archives as archive/zip writes them: data descriptors and deflate.
func TestReadASiCDeflated(t *testing.T) {
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	for _, name := range []string{"a.txt", "b.txt"} {
		e, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		e.Write(make([]byte, 2<<20))
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := ades.ReadASiC(out.Bytes(), ades.ASiCLimits{}); !errors.Is(err, onecrypto.ErrLimit) {
		t.Error("expansion:", err)
	}
	if _, err := ades.ReadASiC(out.Bytes(), ades.ASiCLimits{Ratio: -1}); !errors.Is(err, onecrypto.ErrLimit) {
		t.Error("no room to expand:", err)
	}
	if c, err := ades.ReadASiC(out.Bytes(), ades.ASiCLimits{Ratio: 2000}); err != nil || len(c.Files) != 2 {
		t.Error(err)
	}
}

func TestReadASiCOverlapAndZIP64(t *testing.T) {
	a, b := zipEntry{name: "a.txt", data: "one"}, zipEntry{name: "b.txt", data: "one"}
	data := zipFile("", a, b)
	le := binary.LittleEndian
	directory := int(le.Uint32(data[len(data)-6:]))
	// The second directory record points at the first entry.
	overlap := bytes.Clone(data)
	le.PutUint32(overlap[directory+46+len(a.name)+42:], 0)
	if _, err := ades.ReadASiC(overlap, ades.ASiCLimits{}); !errors.Is(err, onecrypto.ErrFormat) {
		t.Error("overlap:", err)
	}

	// The same file with the end of its directory in ZIP64 form.
	end := len(data) - 22
	z := bytes.Clone(data[:end])
	z = le.AppendUint32(z, 0x06064b50)
	z = le.AppendUint64(z, 44)
	z = append(z, 45, 0, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	for _, v := range []uint64{2, 2, uint64(end - directory), uint64(directory)} {
		z = le.AppendUint64(z, v)
	}
	z = le.AppendUint32(z, 0x07064b50)
	z = le.AppendUint32(z, 0)
	z = le.AppendUint64(z, uint64(end))
	z = le.AppendUint32(z, 1)
	z = append(z, 'P', 'K', 5, 6, 0, 0, 0, 0)
	z = append(z, bytes.Repeat([]byte{0xff}, 12)...)
	z = append(z, 0, 0)
	if c, err := ades.ReadASiC(z, ades.ASiCLimits{}); err != nil || len(c.Files) != 2 {
		t.Error("ZIP64:", err)
	}
	// There is one disk, so the count on it is that of the whole.
	one := bytes.Clone(z)
	le.PutUint64(one[end+24:], 1)
	if _, err := ades.ReadASiC(one, ades.ASiCLimits{}); !errors.Is(err, onecrypto.ErrFormat) {
		t.Error("ZIP64 count on this disk:", err)
	}
	// The two forms of the record must agree.
	le.PutUint16(z[len(z)-12:], 1)
	if _, err := ades.ReadASiC(z, ades.ASiCLimits{}); !errors.Is(err, onecrypto.ErrFormat) {
		t.Error("ZIP64 disagreement:", err)
	}
}

// Sizes ahead of a data descriptor are zero or the true ones.
func TestReadASiCDescriptorSizes(t *testing.T) {
	for name, c := range map[string]struct {
		zero bool
		off  int
		ok   bool
	}{"zero": {true, 0, true}, "equal": {false, 0, true}, "other": {false, 1, false}} {
		e := zipEntry{name: "a.txt", data: "one", descriptor: true, zeroLocal: c.zero, localSize: c.off}
		_, err := ades.ReadASiC(zipFile("", mimetype, e), ades.ASiCLimits{})
		if (err == nil) != c.ok || err != nil && !errors.Is(err, onecrypto.ErrFormat) {
			t.Error(name, err)
		}
	}
}

// What another program would take for something else than this package lists.
func TestReadASiCOtherReadings(t *testing.T) {
	hidden := string(zipFile("", zipEntry{name: "hidden.txt", data: "x"}))
	for name, c := range map[string]struct {
		entry zipEntry
		ok    bool
	}{
		"plain file":                {zipEntry{name: "a", attributes: 0o100644 << 16}, true},
		"folder":                    {zipEntry{name: "d/", attributes: 0o040755<<16 | 0x10}, true},
		"symbolic link":             {zipEntry{name: "a", data: "b", attributes: 0o120777 << 16}, false},
		"named pipe":                {zipEntry{name: "a", attributes: 0o010644 << 16}, false},
		"Unix folder mode":          {zipEntry{name: "a", data: "b", attributes: 0o040755 << 16}, false},
		"DOS folder attribute":      {zipEntry{name: "a", data: "b", attributes: 0x10}, false},
		"UTF-8 marked":              {zipEntry{name: "\u00e9", flags: 1 << 11}, true},
		"UTF-8 not marked":          {zipEntry{name: "\u00e9"}, false},
		"checksum before the data":  {zipEntry{name: "a", data: "b", descriptor: true, zeroLocal: true, localCRC: 1}, false},
		"stored, with a descriptor": {zipEntry{name: "a", data: "b", descriptor: true}, true},
		"descriptor not signed":     {zipEntry{name: "a", data: "b", descriptor: true, unsigned: true}, false},
		"descriptor in the content": {zipEntry{name: "a", data: "PK\x07\x08" + hidden, descriptor: true}, false},
		"the same, sizes ahead":     {zipEntry{name: "a", data: "PK\x07\x08" + hidden}, true},
	} {
		_, err := ades.ReadASiC(zipFile("", mimetype, c.entry), ades.ASiCLimits{})
		if (err == nil) != c.ok || err != nil && !errors.Is(err, onecrypto.ErrFormat) {
			t.Error(name, err)
		}
	}
}
