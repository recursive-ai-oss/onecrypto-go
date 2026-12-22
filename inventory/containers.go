package inventory

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"math"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/textproto"
	"path"
	"strconv"
	"strings"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/policy"
)

// onePast is one more than a limit, to see whether there is more than it
// allows, and the limit itself when there is nothing above it.
func onePast(limit int64) int64 { return min(limit, math.MaxInt64-1) + 1 }

// member reads one member of the container it and scans it.
func (s *scanner) member(it *Item, name string, r io.Reader) {
	if it.depth >= s.o.MaxDepth {
		s.issue(it.Location, LimitExceeded, "nested too deeply")
		return
	}
	limit := min(s.o.MaxMember, s.o.MaxExpanded-s.expanded)
	data, err := io.ReadAll(io.LimitReader(r, onePast(limit)))
	if err != nil {
		s.expanded += min(int64(len(data)), limit)
		s.readError(it.Location, err)
		return
	}
	if int64(len(data)) > limit {
		// What was decompressed counts, although it is dropped.
		s.expanded += limit
		s.issue(it.Location, LimitExceeded, "member too large")
		return
	}
	it.Child(name, data)
}

func (s *scanner) readError(location string, err error) {
	if errors.Is(err, errExpanded) {
		s.issue(location, LimitExceeded, "too much data in containers")
		return
	}
	s.issue(location, Malformed, err.Error())
}

// archive opens the archive formats of the standard library.
func (s *scanner) archive(it *Item) bool {
	data := it.Data
	switch {
	case bytes.HasPrefix(data, []byte("PK\x03\x04")) || bytes.HasPrefix(data, []byte("PK\x05\x06")):
		s.zip(it, bytes.NewReader(data), int64(len(data)))
	case bytes.HasPrefix(data, []byte{0x1f, 0x8b}), bytes.HasPrefix(data, []byte("BZh")), isTar(data):
		s.stream(it, bufio.NewReader(bytes.NewReader(data)))
	default:
		return false
	}
	return true
}

// largeArchive opens an archive too large to hold in memory, reporting
// whether the file is one.
func (s *scanner) largeArchive(location string, f fs.File, size int64) bool {
	it := &Item{Location: location, s: s}
	b := bufio.NewReaderSize(f, 4096)
	head, _ := b.Peek(512)
	switch {
	case bytes.HasPrefix(head, []byte("PK\x03\x04")):
		at, ok := f.(io.ReaderAt)
		if !ok {
			return false
		}
		s.zip(it, at, size)
	case bytes.HasPrefix(head, []byte{0x1f, 0x8b}), bytes.HasPrefix(head, []byte("BZh")), isTar(head):
		s.stream(it, b)
	default:
		return false
	}
	return true
}

func isTar(data []byte) bool { return len(data) >= 512 && string(data[257:262]) == "ustar" }

// The methods of a zip member that decide how its encryption is named
// (APPNOTE.TXT 4.4.5; WinZip AE-x uses 99).
const zipAES = 99

func (s *scanner) zip(it *Item, r io.ReaderAt, size int64) {
	z, err := zip.NewReader(r, size)
	if z == nil {
		s.problem(it.Location, err)
		return
	}
	encrypted := map[uint16]bool{}
	for i, f := range z.File {
		if i >= s.o.MaxMembers {
			s.issue(it.Location, LimitExceeded, "too many members")
			return
		}
		switch {
		case s.stopped || s.ctx.Err() != nil:
			return
		case strings.HasSuffix(f.Name, "/"):
		case f.Flags&1 != 0:
			s.issue(it.Location+"!"+f.Name, Encrypted, "encrypted member")
			aes := f.Method == zipAES
			if !encrypted[f.Method] {
				encrypted[f.Method] = true
				u := use("ZipCrypto", cip, "", 0, "")
				u.Class = policy.Weak
				if aes {
					u = use("AES", cip, "", 0, "")
				}
				it.Add(Asset{Kind: EncryptedData, Usage: Encryption, Algorithms: []AlgorithmUse{u}})
			}
		default:
			rc, err := f.Open()
			if err != nil {
				s.issue(it.Location+"!"+f.Name, Unreadable, err.Error())
				continue
			}
			s.member(it, f.Name, rc)
			rc.Close()
		}
	}
}

var errExpanded = errors.New("inventory: too much data in containers")

// expansion charges what a compressed stream produces, skipped members
// included, against the scan's allowance.
type expansion struct {
	s *scanner
	r io.Reader
}

func (e expansion) Read(p []byte) (int, error) {
	left := e.s.o.MaxExpanded - e.s.expanded
	if left <= 0 {
		return 0, errExpanded
	}
	if err := e.s.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := e.r.Read(p[:min(int64(len(p)), left)])
	e.s.expanded += int64(n)
	return n, err
}

// stream opens a tar file, compressed or not, or a compressed single file.
func (s *scanner) stream(it *Item, b *bufio.Reader) {
	head, _ := b.Peek(3)
	name := strings.TrimSuffix(strings.TrimSuffix(path.Base(it.Location), ".gz"), ".bz2")
	var r io.Reader = b
	switch {
	case bytes.HasPrefix(head, []byte{0x1f, 0x8b}):
		z, err := gzip.NewReader(b)
		if err != nil {
			s.problem(it.Location, err)
			return
		}
		if z.Name != "" {
			name = z.Name
		}
		r = expansion{s, z}
	case bytes.HasPrefix(head, []byte("BZh")):
		r = expansion{s, bzip2.NewReader(b)}
	}
	inner := bufio.NewReaderSize(r, 4096)
	if first, _ := inner.Peek(512); !isTar(first) {
		s.member(it, name, inner)
		return
	}
	t := tar.NewReader(inner)
	for n := 0; !s.stopped && s.ctx.Err() == nil; n++ {
		h, err := t.Next()
		switch {
		case err == io.EOF:
			return
		case h == nil:
			s.readError(it.Location, err)
			return
		case n >= s.o.MaxMembers:
			s.issue(it.Location, LimitExceeded, "too many members")
			return
		case h.Typeflag == tar.TypeReg:
			s.member(it, h.Name, t)
		}
	}
}

// mail opens MIME messages and mbox files, whose parts and attachments are
// scanned as members.
func (s *scanner) mail(it *Item) bool {
	if bytes.HasPrefix(it.Data, []byte("From ")) {
		messages := bytes.Split(it.Data, []byte("\nFrom "))
		if _, _, ok := header(messages[0]); ok || len(messages) > 1 {
			for i, m := range messages {
				if i >= s.o.MaxMembers {
					s.issue(it.Location, LimitExceeded, "too many messages")
					break
				}
				// Past the separator line.
				if _, rest, ok := bytes.Cut(m, []byte("\n")); ok {
					it.Child("message-"+strconv.Itoa(i+1), rest)
				}
			}
			return true
		}
	}
	h, body, ok := header(it.Data)
	if !ok {
		return false
	}
	kind, params, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil {
		kind = "text/plain"
	}
	if !strings.HasPrefix(kind, "multipart/") {
		s.member(it, partName(h, 1), transfer(h, bytes.NewReader(body)))
		return true
	}
	parts := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	for n := 1; !s.stopped; n++ {
		p, err := parts.NextRawPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			s.issue(it.Location, Malformed, "broken MIME message")
			break
		}
		if n > s.o.MaxMembers {
			s.issue(it.Location, LimitExceeded, "too many parts")
			break
		}
		partType := p.Header.Get("Content-Type")
		var r io.Reader = transfer(p.Header, p)
		// A part that is itself a message keeps its header, so that it is
		// read as one.
		if t, _, _ := mime.ParseMediaType(partType); strings.HasPrefix(t, "multipart/") {
			r = io.MultiReader(strings.NewReader("Content-Type: "+partType+"\r\n\r\n"), p)
		}
		s.member(it, partName(p.Header, n), r)
	}
	return true
}

// header splits a message into its header and body, when it starts like one.
func header(data []byte) (textproto.MIMEHeader, []byte, bool) {
	// A header starts with a field name and a colon.
	first, _, _ := bytes.Cut(data[:min(len(data), 1000)], []byte("\n"))
	if bytes.HasPrefix(first, []byte("From ")) {
		_, data, _ = bytes.Cut(data, []byte("\n"))
		first, _, _ = bytes.Cut(data[:min(len(data), 1000)], []byte("\n"))
	}
	name, _, ok := bytes.Cut(first, []byte(":"))
	if !ok || len(name) == 0 || name[0] == '-' || bytes.ContainsAny(name, " \t\x00") {
		return nil, nil, false
	}
	source := bytes.NewReader(data[:min(len(data), 256<<10)])
	b := bufio.NewReader(source)
	h, err := textproto.NewReader(b).ReadMIMEHeader()
	if err != nil || h.Get("Content-Type") == "" && h.Get("Mime-Version") == "" {
		return nil, nil, false
	}
	used := int(source.Size()) - source.Len() - b.Buffered()
	return h, data[used:], true
}

func transfer(h textproto.MIMEHeader, r io.Reader) io.Reader {
	switch strings.ToLower(strings.TrimSpace(h.Get("Content-Transfer-Encoding"))) {
	case "base64":
		return base64.NewDecoder(base64.StdEncoding, r)
	case "quoted-printable":
		return quotedprintable.NewReader(r)
	}
	return r
}

func partName(h textproto.MIMEHeader, n int) string {
	for _, field := range []string{"Content-Disposition", "Content-Type"} {
		if _, params, err := mime.ParseMediaType(h.Get(field)); err == nil {
			if v := params["filename"] + params["name"]; v != "" {
				return v
			}
		}
	}
	return "part-" + strconv.Itoa(n)
}

// pdf lists the signatures of a PDF file. It does not decode object streams
// or encrypted files.
func (s *scanner) pdf(it *Item) {
	if bytes.Contains(it.Data, []byte("/Encrypt")) {
		s.issue(it.Location, Encrypted, "an encrypted PDF is not read")
	}
	for _, found := range pdfSignatures(it.Data, s.o.MaxMembers) {
		if !s.count(it.Location) {
			return
		}
		if err := s.cms(it, found.message, 0); err != nil {
			s.problem(it.Location, err)
		}
	}
}

type pdfSignature struct {
	message []byte
	// covered is what the signature signs, nil if its byte range is unusable.
	covered []byte
}

// pdfSignatures finds the CMS messages in the Contents strings of signature
// dictionaries (ISO 32000-1 12.8), at most max of them.
func pdfSignatures(data []byte, max int) []pdfSignature {
	if !bytes.Contains(data, []byte("/ByteRange")) {
		return nil
	}
	var out []pdfSignature
	rest := data
	for len(out) < max {
		i := bytes.Index(rest, []byte("/Contents"))
		if i < 0 {
			break
		}
		rest = bytes.TrimLeft(rest[i+len("/Contents"):], " \t\r\n")
		// A page's Contents is a reference, and "<<" opens a dictionary.
		if len(rest) < 2 || rest[0] != '<' || rest[1] == '<' {
			continue
		}
		end := bytes.IndexByte(rest, '>')
		if end < 0 {
			break
		}
		value := make([]byte, hex.DecodedLen(end-1))
		_, err := hex.Decode(value, rest[1:end])
		// Where the string starts and ends in the file, which the byte
		// range must leave out and nothing else.
		from := len(data) - len(rest)
		to := from + end + 1
		rest = rest[end:]
		if err != nil || len(value) == 0 || value[0] != 0x30 {
			continue
		}
		// The string is padded with zeros after the message.
		e, _, err := der.Parse(value)
		if err != nil {
			continue
		}
		out = append(out, pdfSignature{message: e.Raw, covered: byteRange(data, from, to)})
	}
	return out
}

// byteRange returns the signed octets when a ByteRange covers the file up to
// the signature string at from and on from to.
func byteRange(data []byte, from, to int) []byte {
	want := [3]int{0, from, to}
	for rest := data; ; {
		i := bytes.Index(rest, []byte("/ByteRange"))
		if i < 0 {
			return nil
		}
		rest = rest[i+len("/ByteRange"):]
		body, ok := bytes.CutPrefix(bytes.TrimLeft(rest[:min(len(rest), 100)], " \t\r\n"), []byte("["))
		if !ok {
			continue
		}
		body, _, ok = bytes.Cut(body, []byte("]"))
		fields := bytes.Fields(body)
		if !ok || len(fields) != 4 {
			continue
		}
		var n [4]int
		for j, f := range fields {
			v, err := strconv.Atoi(string(f))
			if err != nil || v < 0 || v > len(data) {
				v = -1
			}
			n[j] = v
		}
		if [3]int{n[0], n[1], n[2]} == want && n[3] >= 0 && n[3] <= len(data)-to {
			return append(bytes.Clone(data[:from]), data[to:to+n[3]]...)
		}
	}
}
