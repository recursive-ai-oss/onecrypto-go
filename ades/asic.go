package ades

// The containers of ETSI EN 319 162-1: reading and writing the ZIP file and
// the manifests.

import (
	"archive/zip"
	"bytes"
	"cmp"
	"compress/flate"
	"crypto"
	"encoding/binary"
	"hash/crc32"
	"io"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/xmldsig"
)

// ASiCType is the kind of an Associated Signature Container. The zero value is
// neither.
type ASiCType uint8

// The container types.
const (
	// ASiCSimple (ASiC-S) holds one data file.
	ASiCSimple ASiCType = iota + 1
	// ASiCExtended (ASiC-E) holds any number, listed by what signs them.
	ASiCExtended
)

// String returns "ASiC-S", "ASiC-E" or "unknown".
func (t ASiCType) String() string {
	switch t {
	case ASiCSimple:
		return "ASiC-S"
	case ASiCExtended:
		return "ASiC-E"
	}
	return "unknown"
}

const (
	mimeASiCS = "application/vnd.etsi.asic-s+zip"
	mimeASiCE = "application/vnd.etsi.asic-e+zip"
	mimeCMS   = "application/pkcs7-signature"
	mimeToken = "application/vnd.etsi.timestamp-token"
	nsASiC    = "http://uri.etsi.org/02918/v1.2.1#"

	metaInf             = "META-INF/"
	mimetypeName        = "mimetype"
	latestArchive       = metaInf + "ASiCArchiveManifest.xml"
	odfManifestName     = metaInf + "manifest.xml"
	maxManifestObjects  = 4096
	defaultNameLength   = 1024
	defaultEntries      = 10000
	defaultRatio        = 100
	defaultRatioFree    = 1 << 20
	defaultEntryBytes   = 256 << 20
	defaultTotalBytes   = 512 << 20
	defaultMetadataSize = 16 << 20
)

// ASiCLimits bounds what a container may hold. A zero field has the default
// named with it; a negative one is taken as zero room.
type ASiCLimits struct {
	// Entries is the most entries. Default 10000.
	Entries int
	// EntryBytes and TotalBytes bound the inflated size of one entry and of
	// all. Defaults 256 MiB and 512 MiB.
	EntryBytes int64
	TotalBytes int64
	// Ratio is the most an entry larger than RatioFreeBytes may grow when
	// inflated. Defaults 100 and 1 MiB.
	Ratio          int64
	RatioFreeBytes int64
	// NameLength is the longest entry name. Default 1024.
	NameLength int
	// MetadataBytes bounds the mimetype entry and META-INF together. Default
	// 16 MiB.
	MetadataBytes int64
}

func (l ASiCLimits) withDefaults() ASiCLimits {
	l.Entries = cmp.Or(l.Entries, defaultEntries)
	l.EntryBytes = cmp.Or(l.EntryBytes, defaultEntryBytes)
	l.TotalBytes = cmp.Or(l.TotalBytes, defaultTotalBytes)
	l.Ratio = cmp.Or(l.Ratio, defaultRatio)
	l.RatioFreeBytes = cmp.Or(l.RatioFreeBytes, defaultRatioFree)
	l.NameLength = cmp.Or(l.NameLength, defaultNameLength)
	l.MetadataBytes = cmp.Or(l.MetadataBytes, defaultMetadataSize)
	return l
}

// ASiCFile is one entry of a container.
type ASiCFile struct {
	Name string
	Data []byte
}

// ASiCEvidenceKind says what kind of file vouches for data files.
type ASiCEvidenceKind uint8

// The kinds.
const (
	EvidenceCAdES ASiCEvidenceKind = iota + 1
	EvidenceXAdES
	EvidenceTimestamp
	// EvidenceRecord is an evidence record, which is not evaluated.
	EvidenceRecord
)

// String returns "cades", "xades", "timestamp", "evidence-record" or
// "unknown".
func (k ASiCEvidenceKind) String() string {
	switch k {
	case EvidenceCAdES:
		return "cades"
	case EvidenceXAdES:
		return "xades"
	case EvidenceTimestamp:
		return "timestamp"
	case EvidenceRecord:
		return "evidence-record"
	}
	return "unknown"
}

// ASiCEvidence is one signature, time-stamp or evidence record file.
type ASiCEvidence struct {
	File string
	Kind ASiCEvidenceKind
}

// ASiCFinding is something wrong with a container.
type ASiCFinding string

// The findings.
const (
	FindingMimeTypeMissing    ASiCFinding = "mimetype-missing"
	FindingMimeTypeNotFirst   ASiCFinding = "mimetype-not-first"
	FindingMimeTypeCompressed ASiCFinding = "mimetype-compressed"
	FindingMimeTypeExtra      ASiCFinding = "mimetype-extra-field"
	FindingStructure          ASiCFinding = "structure"
	FindingNoSignature        ASiCFinding = "no-signature"
	FindingBadManifest        ASiCFinding = "bad-manifest"
	FindingMissingReference   ASiCFinding = "missing-reference"
	FindingMissingSignature   ASiCFinding = "missing-signature"
	FindingDigestMismatch     ASiCFinding = "digest-mismatch"
	FindingUncovered          ASiCFinding = "uncovered"
	FindingUnsupported        ASiCFinding = "unsupported-evidence"
	FindingArchiveChain       ASiCFinding = "broken-archive-chain"
	// FindingNoDataObject: a signature signs none of the data files.
	FindingNoDataObject ASiCFinding = "signs-no-data-file"
	// FindingTimestampOnly: a data file is under a time-stamp and no passed
	// signature.
	FindingTimestampOnly ASiCFinding = "time-stamp-only"
)

// ASiC is a container held in memory.
type ASiC struct {
	Type ASiCType
	// MimeType is the content of the mimetype entry, empty when there is
	// none.
	MimeType string
	// Files are the entries in the order of the file, directories left out.
	Files []ASiCFile
	// Findings are what reading noticed.
	Findings []ASiCFinding

	limits  ASiCLimits
	comment string
}

// index maps the names of the entries to their content.
func (a *ASiC) index() map[string][]byte {
	out := make(map[string][]byte, len(a.Files))
	for _, f := range a.Files {
		if _, ok := out[f.Name]; !ok {
			out[f.Name] = f.Data
		}
	}
	return out
}

// File returns the content of the entry with the name.
func (a *ASiC) File(name string) ([]byte, bool) {
	for _, f := range a.Files {
		if f.Name == name {
			return f.Data, true
		}
	}
	return nil, false
}

func isDataName(name string) bool {
	return name != mimetypeName && !strings.HasPrefix(name, metaInf)
}

// DataFiles returns the entries outside META-INF, mimetype left out.
func (a *ASiC) DataFiles() []ASiCFile {
	var out []ASiCFile
	for _, f := range a.Files {
		if isDataName(f.Name) {
			out = append(out, f)
		}
	}
	return out
}

// evidenceKind tells a file of META-INF by its name (EN 319 162-1 sections 4.3
// and 4.4); zero for any other file.
func evidenceKind(name string) ASiCEvidenceKind {
	base, ok := strings.CutPrefix(name, metaInf)
	if !ok || strings.Contains(base, "/") {
		return 0
	}
	base = strings.ToLower(base)
	switch ext := path.Ext(base); {
	case strings.HasPrefix(base, "asic"):
	case strings.Contains(base, "evidencerecord") && (ext == ".ers" || ext == ".xml"):
		return EvidenceRecord
	case strings.Contains(base, "signature") && ext == ".p7s":
		return EvidenceCAdES
	case strings.Contains(base, "signature") && ext == ".xml":
		return EvidenceXAdES
	case strings.Contains(base, "timestamp") && ext == ".tst":
		return EvidenceTimestamp
	}
	return 0
}

func isManifestName(name, stem string) bool {
	base, ok := strings.CutPrefix(name, metaInf+stem)
	return ok && !strings.Contains(base, "/") && strings.HasSuffix(base, ".xml")
}

// Evidence returns the signature, time-stamp and evidence record files.
func (a *ASiC) Evidence() []ASiCEvidence {
	var out []ASiCEvidence
	for _, f := range a.Files {
		if k := evidenceKind(f.Name); k != 0 {
			out = append(out, ASiCEvidence{f.Name, k})
		}
	}
	return out
}

// checkName refuses a name that is not a plain relative path, or that has a part
// which a program may write under a shorter name: one ending in a dot or a
// space, or in a semicolon with or without digits behind it, which Info-ZIP
// drops as a version number.
func checkName(name string, max int) error {
	if len(name) > max {
		return limited("entry name length")
	}
	bad := name == "" || !utf8.ValidString(name) || strings.ContainsAny(name, `\:`) ||
		strings.ContainsFunc(name, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) })
	for _, part := range strings.Split(strings.TrimSuffix(name, "/"), "/") {
		bad = bad || part == "" || part == "." || part == ".." || strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") ||
			strings.HasSuffix(strings.TrimRight(part, "0123456789"), ";")
	}
	if bad {
		return formatError("an entry name is not a plain relative path")
	}
	return nil
}

var le = binary.LittleEndian

// zipRecord is what the central directory says of one entry.
type zipRecord struct {
	name                string
	flags, method       uint16
	crc, attributes     uint32
	size, packed, start uint64
}

// readExtra replaces the fields that are all ones by those of the ZIP64 extra
// field, in the order given, and refuses the extra fields with which a header
// can give an entry another name, or make it a link or a folder.
func readExtra(extra []byte, fields ...*uint64) error {
	for len(extra) >= 4 {
		id, n := le.Uint16(extra), int(le.Uint16(extra[2:]))
		if n > len(extra)-4 {
			return formatError("malformed extra field")
		}
		body := extra[4 : 4+n]
		extra = extra[4+n:]
		switch id {
		case 0x7075: // Info-ZIP Unicode path
			return formatError("an entry has a second name")
		// libarchive's external attributes, ASi Unix and PKWARE Unix.
		case 0x6c78, 0x756e, 0x000d:
			return formatError("an extra field can change what an entry is")
		case 1:
			for _, f := range fields {
				if *f == 0xffffffff {
					if len(body) < 8 {
						return formatError("malformed ZIP64 extra field")
					}
					*f, body = le.Uint64(body), body[8:]
				}
			}
			fields = nil
		}
	}
	return nil
}

// blockSize is the block that libarchive, writing a ZIP file to a pipe, fills
// with zeros behind the end record.
const blockSize = 10240

// centralDirectory reads the directory at the end of a ZIP file. It accepts one
// disk, and behind the end record and its comment nothing but the zeros that
// fill up a last block.
func centralDirectory(data []byte, limits ASiCLimits) (records []zipRecord, start uint64, comment string, err error) {
	bad := func() ([]zipRecord, uint64, string, error) {
		return nil, 0, "", formatError("not a ZIP file, or a damaged one")
	}
	// Readers look for the last signature of an end record: it must be the
	// record, and so the comment holds none.
	// Many programs look no further back than a comment can reach, so what
	// follows the end record, comment and padding together, has that limit.
	window := max(len(data)-22-0xffff, 0)
	end := bytes.LastIndex(data[window:], []byte("PK\x05\x06")) + window
	if end < window || len(data)-end < 22 {
		return bad()
	}
	length := 22 + int(le.Uint16(data[end+20:]))
	if length > len(data)-end || !isPadding(data, end+length) {
		return bad()
	}
	eocd := data[end : end+length]
	if le.Uint16(eocd[4:]) != 0 || le.Uint16(eocd[6:]) != 0 || le.Uint16(eocd[8:]) != le.Uint16(eocd[10:]) {
		return bad()
	}
	count, size, offset := uint64(le.Uint16(eocd[10:])), uint64(le.Uint32(eocd[12:])), uint64(le.Uint32(eocd[16:]))
	comment = string(eocd[22:])
	directoryEnd := uint64(end)
	if end >= 20 && le.Uint32(data[end-20:]) == 0x07064b50 {
		at := le.Uint64(data[end-12:])
		if end < 76 || at != uint64(end-76) || le.Uint32(data[at:]) != 0x06064b50 || le.Uint64(data[at+4:]) != 44 {
			return bad()
		}
		r := data[at:]
		// One disk, so the count on it is the count in all.
		if le.Uint64(r[16:]) != 0 || le.Uint64(r[24:]) != le.Uint64(r[32:]) {
			return bad()
		}
		c, s, o := le.Uint64(r[32:]), le.Uint64(r[40:]), le.Uint64(r[48:])
		if count != 0xffff && count != c || size != 0xffffffff && size != s || offset != 0xffffffff && offset != o {
			return bad()
		}
		count, size, offset, directoryEnd = c, s, o, at
	}
	if offset > directoryEnd || size != directoryEnd-offset {
		return bad()
	}
	if count > uint64(max(limits.Entries, 0)) {
		return nil, 0, "", limited("entry count")
	}
	rest := data[offset:directoryEnd]
	for range count {
		if len(rest) < 46 || le.Uint32(rest) != 0x02014b50 {
			return bad()
		}
		n, m, k := int(le.Uint16(rest[28:])), int(le.Uint16(rest[30:])), int(le.Uint16(rest[32:]))
		if len(rest) < 46+n+m+k || le.Uint16(rest[34:]) != 0 {
			return bad()
		}
		r := zipRecord{
			name: string(rest[46 : 46+n]), flags: le.Uint16(rest[8:]), method: le.Uint16(rest[10:]), crc: le.Uint32(rest[16:]), attributes: le.Uint32(rest[38:]),
			packed: uint64(le.Uint32(rest[20:])), size: uint64(le.Uint32(rest[24:])), start: uint64(le.Uint32(rest[42:])),
		}
		if err := readExtra(rest[46+n:46+n+m], &r.size, &r.packed, &r.start); err != nil {
			return nil, 0, "", err
		}
		records = append(records, r)
		rest = rest[46+n+m+k:]
	}
	if len(rest) != 0 {
		return bad()
	}
	return records, offset, comment, nil
}

// isPadding reports whether what follows the first used octets of a file is
// nothing, or fewer than blockSize zeros that end on a multiple of it.
func isPadding(data []byte, used int) bool {
	rest := data[used:]
	if len(rest) == 0 {
		return true
	}
	return len(rest) < blockSize && len(data)%blockSize == 0 && len(bytes.TrimLeft(rest, "\x00")) == 0
}

// The offsets of the marks of other formats, and how much of a file holds them
// all.
const (
	tarChecksumAt = 148
	imageMarkAt   = 32769
	markedLength  = imageMarkAt + 5
)

// checkOtherFormats refuses a file that is also an archive or a disk image of
// another format, told by marks away from its first octet, where a ZIP file has
// its own. Some programs prefer the other format and unpack what it holds. The
// offset returned with the error is that of the mark.
func checkOtherFormats(data []byte) (int, error) {
	if len(data) >= 512 && isTarHeader(data[:512]) {
		return tarChecksumAt, formatError("the file is a tar archive too")
	}
	// The first volume descriptor of an ISO 9660 image (CD001) or of a UDF
	// volume (BEA01, ECMA-167 2/9.2) follows 32 KiB that the format leaves free.
	if len(data) >= markedLength {
		if mark := string(data[imageMarkAt:markedLength]); mark == "CD001" || mark == "BEA01" {
			return imageMarkAt, formatError("the file is a disk image too")
		}
	}
	return 0, nil
}

// expandsTooMuch reports whether inflating packed octets to size is more growth
// than is allowed an entry larger than free.
func expandsTooMuch(size, packed, ratio, free int64) bool {
	return size > free && (ratio < 0 || size/ratio > packed)
}

// isTarHeader reports whether the 512 octets carry their own tar checksum, with
// the magic of POSIX or without it. The checksum is the sum of the octets, taken
// as unsigned or as signed, with the field that holds it read as spaces.
func isTarHeader(h []byte) bool {
	var unsigned, signed int64
	for i, c := range h {
		if i >= 148 && i < 156 {
			c = ' '
		}
		unsigned += int64(c)
		signed += int64(int8(c))
	}
	sum := tarNumber(h[148:156])
	return sum == unsigned || sum == signed
}

// tarNumber reads a numeric field of a tar header as leniently as any program
// does: base 256, or octal behind white space, zero octets, a sign or the
// prefix 0o, with underscores between the digits, up to the first other octet.
func tarNumber(field []byte) int64 {
	switch field[0] {
	case 0x80:
		return int64(binary.BigEndian.Uint64(field) &^ (1 << 63))
	case 0xff:
		return int64(binary.BigEndian.Uint64(field))
	}
	var n int64
	for _, c := range bytes.TrimLeft(field, " \t\n\v\f\r\x00+_0o") {
		switch {
		case c >= '0' && c <= '7':
			n = n<<3 | int64(c-'0')
		case c != '_':
			return n
		}
	}
	return n
}

// checkKind refuses an entry whose attributes make a program unpack something
// other than the file or folder it is listed as here, or nothing. The high half of the external
// attributes is the Unix file mode, the low octet the DOS attributes (PKWARE
// APPNOTE 4.4.15). The mode is judged whatever system the entry says it was made
// on, because not every reader asks.
func (r *zipRecord) checkKind() error {
	const volumeLabel, dosFolder, typeMask, unixFolder, regular = 0x08, 0x10, 0o170000, 0o040000, 0o100000
	// Info-ZIP unpacks nothing for a volume label.
	if r.attributes&volumeLabel != 0 {
		return formatError("an entry is marked as a volume label")
	}
	mode := r.attributes >> 16 & typeMask
	if mode != 0 && mode != regular && mode != unixFolder {
		return formatError("an entry is a link or a special file")
	}
	if (mode == unixFolder || r.attributes&dosFolder != 0) && !strings.HasSuffix(r.name, "/") {
		return formatError("a file is marked as a folder")
	}
	return nil
}

// local checks the local header of an entry against the directory and returns
// its packed data and the offset at which the entry ends. The directory starts
// at limit, and next is where the following record starts, or limit.
func (r *zipRecord) local(data []byte, limit, next uint64) (packed []byte, end uint64, extra int, err error) {
	disagree := formatError("a local header disagrees with the central directory")
	if r.start > limit || limit-r.start < 30 {
		return nil, 0, 0, disagree
	}
	h := data[r.start:limit]
	n, m := uint64(le.Uint16(h[26:])), uint64(le.Uint16(h[28:]))
	if le.Uint32(h) != 0x04034b50 || uint64(len(h)) < 30+n+m || string(h[30:30+n]) != r.name ||
		le.Uint16(h[6:]) != r.flags || le.Uint16(h[8:]) != r.method {
		return nil, 0, 0, disagree
	}
	descriptor := r.flags&8 != 0
	packedSize, size := uint64(le.Uint32(h[18:])), uint64(le.Uint32(h[22:]))
	if err := readExtra(h[30+n:30+n+m], &size, &packedSize); err != nil {
		return nil, 0, 0, err
	}
	// Ahead of a data descriptor the sizes are zero; a reader that goes by
	// the local header must not find other ones.
	if descriptor && (packedSize != 0 && packedSize != r.packed || size != 0 && size != r.size) {
		return nil, 0, 0, disagree
	}
	if descriptor && le.Uint32(h[14:]) != 0 && le.Uint32(h[14:]) != r.crc {
		return nil, 0, 0, disagree
	}
	if !descriptor && (le.Uint32(h[14:]) != r.crc || packedSize != r.packed || size != r.size) {
		return nil, 0, 0, disagree
	}
	from := r.start + 30 + n + m
	if r.packed > limit-from {
		return nil, 0, 0, disagree
	}
	packed, end = data[from:from+r.packed], from+r.packed
	if descriptor {
		// The sizes of a descriptor take four octets or eight, and those of an
		// empty entry can be read either way: the one that fits ends where the
		// next record starts.
		next = min(next, limit)
		if next < end {
			return nil, 0, 0, disagree
		}
		d := data[end:next]
		signed := 0
		if len(d) >= 4 && le.Uint32(d) == 0x08074b50 {
			signed = 4
		}
		d = d[signed:]
		// A program that goes through the file from the front finds the end of
		// a stored entry only by looking for the signature of the descriptor.
		// One inside the content would end the entry early, and what follows
		// would be read as further entries.
		if r.method == zip.Store && (signed == 0 || bytes.Contains(packed, []byte("PK\x07\x08"))) {
			return nil, 0, 0, formatError("the end of a stored entry is ambiguous")
		}
		switch {
		case len(d) == 12 && le.Uint32(d) == r.crc && uint64(le.Uint32(d[4:])) == r.packed && uint64(le.Uint32(d[8:])) == r.size:
			end += uint64(signed) + 12
		case len(d) == 20 && le.Uint32(d) == r.crc && le.Uint64(d[4:]) == r.packed && le.Uint64(d[12:]) == r.size:
			end += uint64(signed) + 20
		default:
			return nil, 0, 0, disagree
		}
	}
	return packed, end, int(m), nil
}

// foldName is the form in which two entry names are the same to a file system
// that takes no account of case or of a trailing slash.
func foldName(name string) string {
	return strings.ToLower(strings.ToUpper(strings.TrimSuffix(name, "/")))
}

// entryNames holds the names of the entries of one container, to refuse those
// that cannot be unpacked side by side.
type entryNames struct {
	seen         map[string]string // the name, by its folded form
	folded, file []string          // all the folded names, and those of files
}

// add refuses a name that differs from an earlier one in case only, or not at
// all.
func (e *entryNames) add(name string) error {
	folded := foldName(name)
	if _, ok := e.seen[folded]; ok {
		return formatError("two entries have the same name")
	}
	if e.seen == nil {
		e.seen = map[string]string{}
	}
	e.seen[folded] = name
	e.folded = append(e.folded, folded)
	if !strings.HasSuffix(name, "/") {
		e.file = append(e.file, folded)
	}
	return nil
}

// checkPaths refuses a name whose path goes through the name of a file: no file
// system holds both, and some programs keep the folder and lose the file. It
// returns the name of that file with the error.
func (e *entryNames) checkPaths() (string, error) {
	slices.Sort(e.folded)
	for _, f := range e.file {
		below := f + "/"
		if i, _ := slices.BinarySearch(e.folded, below); i < len(e.folded) && strings.HasPrefix(e.folded[i], below) {
			return e.seen[f], formatError("an entry is below a file")
		}
	}
	return "", nil
}

// ReadASiC reads a container. It refuses a duplicate name, also one differing
// only in case; a name below the name of a file; a name that is not a plain
// relative path, or has a part ending in a dot, a space, or a semicolon and
// digits; a second name for an entry; an encrypted entry; a link, a special
// file, a volume label or a file marked as a folder, and the extra fields that
// can make an entry one; a local header that differs from the central directory;
// end records that differ; a stored entry whose end is ambiguous; data outside
// the entries, but for zeros that fill up a last block of 10240 octets; and a
// file that is also a tar archive or has the mark of an ISO 9660 or UDF image.
//
// It also refuses a name outside ASCII that is not marked as UTF-8. This is a
// choice: the ZIP specification lets such a name be read as code page 437, and
// so as another name than the one signed, though some honest programs write
// UTF-8 without the mark.
//
// These checks are against known ways in which programs disagree about a ZIP
// file. They are no promise that every program unpacks what is read here.
// Reading verifies nothing.
func ReadASiC(data []byte, limits ASiCLimits) (*ASiC, error) {
	limits = limits.withDefaults()
	records, directory, comment, err := centralDirectory(data, limits)
	if err != nil {
		return nil, err
	}
	if _, err := checkOtherFormats(data); err != nil {
		return nil, err
	}
	a := &ASiC{limits: limits, comment: comment}
	slices.SortStableFunc(records, func(x, y zipRecord) int { return cmp.Compare(x.start, y.start) })
	var names entryNames
	var next uint64
	var total, metadata int64
	for i, r := range records {
		if err := checkName(r.name, limits.NameLength); err != nil {
			return nil, err
		}
		// Without bit 11 many programs read a name as code page 437 (APPNOTE
		// appendix D), and so as another name than the one that is signed.
		if r.flags&(1<<11) == 0 && strings.ContainsFunc(r.name, func(c rune) bool { return c >= utf8.RuneSelf }) {
			return nil, formatError("a name outside ASCII is not marked as UTF-8")
		}
		if err := r.checkKind(); err != nil {
			return nil, err
		}
		if err := names.add(r.name); err != nil {
			return nil, err
		}
		if r.flags&(1|1<<6|1<<13) != 0 {
			return nil, unsupported("an encrypted entry")
		}
		if r.method != zip.Store && r.method != zip.Deflate {
			return nil, unsupported("compression method of an entry")
		}
		if r.start != next {
			return nil, formatError("data outside the entries, or entries over each other")
		}
		following := directory
		if i+1 < len(records) {
			following = records[i+1].start
		}
		packed, end, extra, err := r.local(data, directory, following)
		if err != nil {
			return nil, err
		}
		next = end
		if r.size > uint64(max(limits.EntryBytes, 0)) || r.size > uint64(max(limits.TotalBytes-total, 0)) {
			return nil, limited("inflated size")
		}
		size := int64(r.size)
		total += size
		if !isDataName(r.name) {
			if metadata += size; metadata > limits.MetadataBytes {
				return nil, limited("metadata size")
			}
		}
		if expandsTooMuch(size, int64(len(packed)), limits.Ratio, limits.RatioFreeBytes) {
			return nil, limited("expansion ratio")
		}
		content := packed
		if r.method == zip.Deflate {
			in := bytes.NewReader(packed)
			out, err := io.ReadAll(io.LimitReader(flate.NewReader(in), size+1))
			if err != nil || in.Len() != 0 {
				return nil, formatError("an entry cannot be inflated")
			}
			content = out
		}
		if int64(len(content)) != size || crc32.ChecksumIEEE(content) != r.crc {
			return nil, formatError("an entry does not have its stated size and checksum")
		}
		if strings.HasSuffix(r.name, "/") {
			if size != 0 {
				return nil, formatError("a directory with content")
			}
			continue
		}
		if r.name == mimetypeName {
			a.MimeType = string(content)
			if i != 0 {
				a.Findings = append(a.Findings, FindingMimeTypeNotFirst)
			}
			if r.method != zip.Store {
				a.Findings = append(a.Findings, FindingMimeTypeCompressed)
			}
			if extra != 0 {
				a.Findings = append(a.Findings, FindingMimeTypeExtra)
			}
		}
		a.Files = append(a.Files, ASiCFile{r.name, content})
	}
	if next != directory {
		return nil, formatError("data outside the entries, or entries over each other")
	}
	if _, err := names.checkPaths(); err != nil {
		return nil, err
	}
	switch a.MimeType {
	case mimeASiCS:
		a.Type = ASiCSimple
	case mimeASiCE:
		a.Type = ASiCExtended
	case "":
		a.Findings = append(a.Findings, FindingMimeTypeMissing)
		a.Type = ASiCExtended
		if len(a.DataFiles()) == 1 && !slices.ContainsFunc(a.Files, func(f ASiCFile) bool { return isManifestName(f.Name, "ASiCManifest") }) {
			a.Type = ASiCSimple
		}
	default:
		return nil, errs.New(errs.ErrFormat, "ades: the mimetype entry is not that of a signature container")
	}
	return a, nil
}

// Bytes writes the container, the mimetype entry first and stored. It fails on
// what [ReadASiC] would refuse for its names or for looking like another format,
// as [NewASiC] does. A file that deflates further than ReadASiC allows by
// default is stored as it is.
func (a *ASiC) Bytes() ([]byte, error) {
	if err := a.checkEntries(); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	entries, err := a.write(&out)
	if err != nil {
		return nil, err
	}
	if err := checkWritten(out.Bytes(), entries); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// writtenEntry is where the local header of a file starts in what was written.
type writtenEntry struct {
	name string
	at   int
}

type countingWriter struct {
	w io.Writer
	n int
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += n
	return n, err
}

// deflateLevel is the one archive/zip compresses with.
const deflateLevel = 5

// method is deflate, unless ReadASiC would take the entry for a decompression
// bomb.
func method(data []byte) (uint16, error) {
	size := int64(len(data))
	// A stored entry of 4 GiB or more would need a form that is not written.
	if size <= defaultRatioFree || uint64(size) >= 0xffffffff {
		return zip.Deflate, nil
	}
	packed := &countingWriter{w: io.Discard}
	w, err := flate.NewWriter(packed, deflateLevel)
	if err != nil {
		return 0, err
	}
	if _, err := w.Write(data); err != nil {
		return 0, err
	}
	if err := w.Close(); err != nil {
		return 0, err
	}
	if expandsTooMuch(size, int64(packed.n), defaultRatio, defaultRatioFree) {
		return zip.Store, nil
	}
	return zip.Deflate, nil
}

// write writes the ZIP file to out, and returns where its files start. It
// stops at the first error of out, with what it has found so far.
func (a *ASiC) write(out io.Writer) (entries []writtenEntry, err error) {
	counted := &countingWriter{w: out}
	w := zip.NewWriter(counted)
	// started notes the entry whose header was just written.
	started := func(name string) error {
		err := w.Flush()
		entries = append(entries, writtenEntry{name, counted.n - 30 - len(name)})
		return err
	}
	stored := func(name string, data []byte) error {
		h := &zip.FileHeader{
			Name: name, Method: zip.Store, CRC32: crc32.ChecksumIEEE(data),
			CompressedSize64: uint64(len(data)), UncompressedSize64: uint64(len(data)),
		}
		if strings.ContainsFunc(name, func(c rune) bool { return c >= utf8.RuneSelf }) {
			h.Flags = 1 << 11
		}
		e, err := w.CreateRaw(h)
		if err != nil {
			return err
		}
		if err := started(name); err != nil {
			return err
		}
		_, err = e.Write(data)
		return err
	}
	mime := mimeASiCE
	if a.Type == ASiCSimple {
		mime = mimeASiCS
	}
	if err := stored(mimetypeName, []byte(mime)); err != nil {
		return entries, err
	}
	for _, f := range a.Files {
		if f.Name == mimetypeName {
			continue
		}
		m, err := method(f.Data)
		if err != nil {
			return entries, err
		}
		if m == zip.Store {
			if err := stored(f.Name, f.Data); err != nil {
				return entries, err
			}
			continue
		}
		e, err := w.CreateHeader(&zip.FileHeader{Name: f.Name, Method: zip.Deflate})
		if err != nil {
			return entries, err
		}
		if err := started(f.Name); err != nil {
			return entries, err
		}
		if _, err := e.Write(f.Data); err != nil {
			return entries, err
		}
	}
	if err := w.SetComment(a.comment); err != nil {
		return entries, formatError("container comment")
	}
	return entries, w.Close()
}

// ASiCManifest is an ASiCManifest file (EN 319 162-1 annex A.4): what a
// signature or time-stamp of the container is over.
type ASiCManifest struct {
	// Signature is the entry name of the signature or time-stamp token.
	Signature         string
	SignatureMimeType string
	Objects           []ASiCObject
}

// ASiCObject is one DataObjectReference of a manifest.
type ASiCObject struct {
	// URI is as written and Name the entry it names.
	URI, Name string
	// DigestAlgorithm is the URI of the DigestMethod.
	DigestAlgorithm string
	Digest          []byte
	MimeType        string
	// Rootfile marks the object the signer points out as the main one, or in
	// an archive manifest the previous one.
	Rootfile bool
}

// entryName reads a URI reference of a manifest or signature as an entry name.
func entryName(uri string) (string, error) {
	if strings.ContainsAny(uri, "?#") {
		return "", formatError("a reference is not to an entry")
	}
	name, err := url.PathUnescape(uri)
	if err != nil || strings.HasSuffix(name, "/") {
		return "", formatError("a reference is not to an entry")
	}
	if err := checkName(name, 1<<16); err != nil {
		return "", err
	}
	return name, nil
}

func entryURI(name string) string {
	parts := strings.Split(name, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

// ParseASiCManifest reads an ASiCManifest. A reference that is not to an entry
// of the container, such as a URL, is an error. Nothing is fetched.
func ParseASiCManifest(data []byte, limits xmldsig.Limits) (*ASiCManifest, error) {
	d, err := xmldsig.Parse(data, limits)
	if err != nil {
		return nil, err
	}
	bad := formatError("malformed ASiCManifest")
	root := d.Root()
	if !isName(root, nsASiC, "ASiCManifest") {
		return nil, bad
	}
	signatures := childrenNamed(root, nsASiC, "SigReference")
	objects := childrenNamed(root, nsASiC, "DataObjectReference")
	if len(signatures) != 1 || len(objects) == 0 {
		return nil, bad
	}
	if len(objects) > maxManifestObjects {
		return nil, limited("manifest reference count")
	}
	m := &ASiCManifest{}
	uri, _ := signatures[0].Attr("", "URI")
	if m.Signature, err = entryName(uri); err != nil {
		return nil, err
	}
	m.SignatureMimeType, _ = signatures[0].Attr("", "MimeType")
	seen := map[string]bool{}
	for _, o := range objects {
		var x ASiCObject
		x.URI, _ = o.Attr("", "URI")
		if x.Name, err = entryName(x.URI); err != nil {
			return nil, err
		}
		methods := childrenNamed(o, xmldsig.Namespace, "DigestMethod")
		values := childrenNamed(o, xmldsig.Namespace, "DigestValue")
		if len(methods) != 1 || len(values) != 1 || seen[x.Name] {
			return nil, bad
		}
		seen[x.Name] = true
		x.DigestAlgorithm, _ = methods[0].Attr("", "Algorithm")
		if x.Digest, err = binaryValue(values[0]); err != nil {
			return nil, err
		}
		x.MimeType, _ = o.Attr("", "MimeType")
		root, _ := o.Attr("", "Rootfile")
		x.Rootfile = root == "true" || root == "1"
		m.Objects = append(m.Objects, x)
	}
	return m, nil
}

func mimeTypeOf(name string) string {
	switch strings.ToLower(path.Ext(name)) {
	case ".txt":
		return "text/plain"
	case ".xml":
		return "text/xml"
	case ".pdf":
		return "application/pdf"
	case ".p7s":
		return mimeCMS
	case ".tst":
		return mimeToken
	}
	return "application/octet-stream"
}

// NewASiCManifest writes a manifest saying that the signature or token in the
// entry signature is over the files. hash zero means SHA-256. rootfile, when
// not empty, is the name of one of the files.
func NewASiCManifest(signature, signatureMimeType string, files []ASiCFile, hash crypto.Hash, rootfile string) ([]byte, error) {
	hash = cmp.Or(hash, crypto.SHA256)
	if digestURI(hash) == "" || hash == crypto.SHA1 || !hash.Available() {
		return nil, unsupported("manifest hash function")
	}
	if len(files) == 0 || len(files) > maxManifestObjects {
		return nil, formatError("a manifest lists between one and " + strconv.Itoa(maxManifestObjects) + " files")
	}
	if err := checkName(signature, defaultNameLength); err != nil {
		return nil, naming(err, signature)
	}
	var names entryNames
	for _, f := range files {
		if err := checkName(f.Name, defaultNameLength); err != nil {
			return nil, naming(err, f.Name)
		}
		if err := names.add(f.Name); err != nil {
			return nil, naming(err, f.Name)
		}
	}
	if file, err := names.checkPaths(); err != nil {
		return nil, naming(err, file)
	}
	if rootfile != "" && names.seen[foldName(rootfile)] != rootfile {
		return nil, formatError("the root file is not among the files")
	}
	w := &xmlWriter{}
	w.open("asic:ASiCManifest", "xmlns:asic", nsASiC, "xmlns:ds", xmldsig.Namespace)
	w.open("asic:SigReference", "URI", entryURI(signature), "MimeType", signatureMimeType)
	w.close("asic:SigReference")
	for _, f := range files {
		root := ""
		if f.Name == rootfile {
			root = "true"
		}
		w.open("asic:DataObjectReference", "URI", entryURI(f.Name), "MimeType", mimeTypeOf(f.Name), "Rootfile", root)
		w.digest(hash, digest(hash, f.Data))
		w.close("asic:DataObjectReference")
	}
	w.close("asic:ASiCManifest")
	return w.b, nil
}
