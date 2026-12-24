package inventory

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/internal/pbe"
	"recursiveai.org/go/onecrypto/policy"
)

// Options bounds and steers a scan. A nil pointer or a zero field means the
// default given beside it.
type Options struct {
	// Time is the reference time of the report. Default the present.
	Time time.Time
	// MaxDepth is the deepest nesting of containers opened: archives,
	// messages and the containers of detectors. Default 8.
	MaxDepth int
	// MaxRead is the largest file read into memory as a whole. Larger
	// archives are still opened member by member. Default 32 MiB.
	MaxRead int64
	// MaxMember is the largest member of a container that is opened. Default
	// 32 MiB.
	MaxMember int64
	// MaxExpanded is the most data taken out of containers in one scan.
	// Default 2 GiB.
	MaxExpanded int64
	// MaxItems is the most files and members looked at. Default 2,000,000.
	MaxItems int
	// MaxMembers is the most members of one container. Default 200,000.
	MaxMembers int
	// MaxUnlocks is the most password-protected items the password is tried
	// on. Default 64.
	MaxUnlocks int
	// MaxPasswordWork is the most key derivation the password costs in one
	// scan, over all items together: one PBKDF2 or PKCS #12 iteration counts
	// as one, and so does one unit of scrypt's N*r*p. An item that does not
	// fit in what is left is not opened, and is listed as an issue of kind
	// LimitExceeded; cheaper items after it still are. The files choose the
	// cost, up to the per-item bounds of Limits. Default 1<<26, which can take
	// about a minute and, for scrypt, 1 to 2 GiB at a time.
	MaxPasswordWork int64
	// FollowSymlinks follows symbolic links found in a directory, wherever
	// they lead. A path the caller names is followed in any case.
	FollowSymlinks bool
	// Password opens encrypted private keys and PKCS #12 files, so that what
	// is inside is listed too.
	Password []byte `json:"-"`
	// ExpiryWarning is how long before its end a certificate is reported.
	// Default 30 days; negative reports only what has expired.
	ExpiryWarning time.Duration
	// Detectors are asked about each item before the built-in formats.
	Detectors []Detector
	// Classify replaces policy.Classify.
	Classify func(policy.AlgorithmInfo) policy.Class
	// Limits bounds the parsing of each structure and the key derivation of
	// each protected item; MaxPasswordWork bounds all items together.
	Limits policy.Limits
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (Options) String() string { return "inventory.Options" }

// GoString does the same for %#v.
func (v Options) GoString() string { return v.String() }

func (o *Options) withDefaults() Options {
	var v Options
	if o != nil {
		v = *o
	}
	if v.Time.IsZero() {
		v.Time = time.Now()
	}
	def := func(n *int, d int) {
		if *n <= 0 {
			*n = d
		}
	}
	def64 := func(n *int64, d int64) {
		if *n <= 0 {
			*n = d
		}
	}
	def(&v.MaxDepth, 8)
	def(&v.MaxItems, 2_000_000)
	def(&v.MaxMembers, 200_000)
	def(&v.MaxUnlocks, 64)
	def64(&v.MaxRead, 32<<20)
	def64(&v.MaxPasswordWork, 1<<26)
	def64(&v.MaxMember, 32<<20)
	def64(&v.MaxExpanded, 2<<30)
	if v.ExpiryWarning == 0 {
		v.ExpiryWarning = defaultExpiryWarning
	}
	return v
}

// Detector recognises a format of the caller's own.
type Detector interface {
	// Detect looks at one item and reports whether the format is its own, in
	// which case nothing else looks at it. It adds what it finds with
	// [Item.Add] and hands on what is inside with [Item.Child]. An error is
	// listed as an issue of the item: one matching onecrypto.ErrLimit,
	// ErrPassphrase or ErrFormat under that kind. The data must not be kept
	// or changed.
	Detect(item *Item) (bool, error)
}

// Item is a file, or a member of a container, being scanned.
type Item struct {
	// Location is as in [Asset].
	Location string
	// Data is the content.
	Data []byte

	s     *scanner
	depth int
}

// Add puts an asset found in the item into the report and returns its ID. An
// empty Location means the item's.
func (it *Item) Add(a Asset) string {
	if a.Location == "" {
		a.Location = it.Location
	}
	return it.s.report.Add(a)
}

// Child scans data found inside the item under name, within the limits of the
// scan. A limit that stops it is listed as an issue.
func (it *Item) Child(name string, data []byte) {
	if !it.s.openChild(it, int64(len(data))) {
		return
	}
	it.s.item(it.Location+"!"+name, data, it.depth+1)
}

type scanner struct {
	ctx    context.Context
	o      Options
	report *Report

	items, unlocks int
	expanded       int64
	// work is what is left of MaxPasswordWork.
	work pbe.Total
	// stopped is set once a limit of the whole scan is reached.
	stopped bool
}

func newScanner(ctx context.Context, opts *Options) *scanner {
	o := opts.withDefaults()
	return &scanner{ctx: ctx, o: o, work: pbe.Total{Left: o.MaxPasswordWork}, report: &Report{Time: o.Time, expiryWarning: o.ExpiryWarning, classify: o.Classify}}
}

func (s *scanner) issue(location string, kind IssueKind, detail string) {
	if len(s.report.Issues) < 10_000 {
		s.report.Issues = append(s.report.Issues, Issue{location, kind, detail})
	}
}

// count admits one more item, and says when the scan has to stop.
func (s *scanner) count(location string) bool {
	if s.stopped || s.ctx.Err() != nil {
		return false
	}
	if s.items >= s.o.MaxItems {
		s.stopped = true
		s.issue(location, LimitExceeded, "too many items")
		return false
	}
	s.items++
	return true
}

// openChild admits a member of size octets of the container it.
func (s *scanner) openChild(it *Item, size int64) bool {
	switch {
	case it.depth >= s.o.MaxDepth:
		s.issue(it.Location, LimitExceeded, "nested too deeply")
	case size > s.o.MaxMember:
		s.issue(it.Location, LimitExceeded, "member too large")
	case size > s.o.MaxExpanded-s.expanded:
		s.issue(it.Location, LimitExceeded, "too much data in containers")
	default:
		s.expanded += size
		return s.count(it.Location)
	}
	return false
}

// ScanBytes scans data held in memory, naming it name in the report.
func ScanBytes(ctx context.Context, name string, data []byte, opts *Options) (*Report, error) {
	s := newScanner(ctx, opts)
	if s.count(name) {
		if int64(len(data)) > s.o.MaxRead {
			s.issue(name, LimitExceeded, "too large")
		} else {
			s.item(name, data, 0)
		}
	}
	return s.done()
}

func (s *scanner) done() (*Report, error) {
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	// The gravest first; within that, the order of finding.
	slices.SortStableFunc(s.report.Findings, func(a, b Finding) int { return int(b.Severity) - int(a.Severity) })
	return s.report, nil
}

// Scan scans the files and directories named. What cannot be read is listed
// in the report's Issues; the error is for a cancelled context or no paths.
//
// Only regular files are opened. The tree should not be changing under an
// untrusted hand while it is scanned.
func Scan(ctx context.Context, opts *Options, paths ...string) (*Report, error) {
	if len(paths) == 0 {
		return nil, errNoPaths
	}
	s := newScanner(ctx, opts)
	for _, p := range paths {
		info, err := os.Stat(p)
		switch {
		case err != nil:
			s.issue(filepath.ToSlash(p), Unreadable, reason(err))
		case info.IsDir():
			prefix := filepath.ToSlash(filepath.Clean(p))
			if prefix == "." {
				prefix = ""
			}
			s.walk(os.DirFS(p), prefix, ".", []fs.FileInfo{info})
		case s.count(filepath.ToSlash(p)):
			s.file(filepath.ToSlash(p), info, func() (fs.File, error) { return os.Open(p) })
		}
	}
	return s.done()
}

// ScanFS is Scan over a file system, with paths as [fs.ValidPath] has them; no
// paths means all of it. With FollowSymlinks the file system decides what a
// link may lead to.
func ScanFS(ctx context.Context, fsys fs.FS, opts *Options, paths ...string) (*Report, error) {
	if len(paths) == 0 {
		paths = []string{"."}
	}
	s := newScanner(ctx, opts)
	for _, p := range paths {
		info, err := fs.Stat(fsys, p)
		switch {
		case err != nil:
			s.issue(p, Unreadable, reason(err))
		case info.IsDir():
			prefix := p
			if p == "." {
				prefix = ""
			}
			s.walk(fsys, prefix, p, []fs.FileInfo{info})
		case s.count(p):
			s.file(p, info, func() (fs.File, error) { return fsys.Open(p) })
		}
	}
	return s.done()
}

var errNoPaths = errors.New("inventory: no paths to scan")

// reason is an error without the path, which a report has already.
func reason(err error) string {
	var p *fs.PathError
	if errors.As(err, &p) {
		return p.Err.Error()
	}
	return err.Error()
}

// maxDirectories bounds how deep a directory tree is followed.
const maxDirectories = 128

// walk scans a directory. above holds the directories being walked, so that a
// link back into one of them is not followed round.
func (s *scanner) walk(fsys fs.FS, prefix, dir string, above []fs.FileInfo) {
	entries, err := fs.ReadDir(fsys, dir)
	location := path.Join(prefix, ".")
	if err != nil {
		s.issue(location, Unreadable, reason(err))
	}
	for _, e := range entries {
		name := path.Join(dir, e.Name())
		at := path.Join(prefix, e.Name())
		if e.Type()&fs.ModeSymlink != 0 && !s.o.FollowSymlinks {
			continue
		}
		if !s.count(at) {
			return
		}
		var info fs.FileInfo
		if e.Type()&fs.ModeSymlink != 0 {
			info, err = fs.Stat(fsys, name)
		} else {
			info, err = e.Info()
		}
		switch {
		case err != nil:
			s.issue(at, Unreadable, reason(err))
		case !info.IsDir():
			s.file(at, info, func() (fs.File, error) { return fsys.Open(name) })
		case len(above) >= maxDirectories:
			s.issue(at, LimitExceeded, "directories nested too deeply")
		default:
			loop := false
			for _, a := range above {
				loop = loop || os.SameFile(a, info)
			}
			if !loop {
				s.walk(fsys, at, name, append(above, info))
			}
		}
	}
}

// file reads one file. Devices and pipes are passed over: opening one can
// block or never end.
func (s *scanner) file(location string, info fs.FileInfo, open func() (fs.File, error)) {
	if !info.Mode().IsRegular() {
		return
	}
	f, err := open()
	if err != nil {
		s.issue(location, Unreadable, reason(err))
		return
	}
	defer f.Close()
	if info.Size() <= s.o.MaxRead {
		data, err := io.ReadAll(io.LimitReader(f, onePast(s.o.MaxRead)))
		switch {
		case err != nil:
			s.issue(location, Unreadable, reason(err))
		case int64(len(data)) > s.o.MaxRead:
			s.issue(location, LimitExceeded, "file too large")
		default:
			s.item(location, data, 0)
		}
		return
	}
	// Too large to hold, but an archive can be taken member by member.
	if !s.largeArchive(location, f, info.Size()) {
		s.issue(location, LimitExceeded, "file too large")
	}
}

// problem lists an error of reading an item.
func (s *scanner) problem(location string, err error) {
	kind := Malformed
	switch {
	case errors.Is(err, onecrypto.ErrLimit):
		kind = LimitExceeded
	case errors.Is(err, onecrypto.ErrPassphrase):
		kind = Encrypted
	}
	s.issue(location, kind, err.Error())
}

// item looks at the content of one file or member.
func (s *scanner) item(location string, data []byte, depth int) {
	it := &Item{Location: location, Data: data, s: s, depth: depth}
	// A fault in a parser or a detector costs that item, not the scan.
	defer func() {
		if recover() != nil {
			s.issue(location, Malformed, "could not be read")
		}
	}()
	for _, d := range s.o.Detectors {
		mine, err := d.Detect(it)
		if err != nil {
			s.problem(location, err)
		}
		if mine {
			return
		}
	}
	s.detect(it)
}
