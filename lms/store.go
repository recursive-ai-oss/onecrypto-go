package lms

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"sync"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/hbsstate"
)

// Store durably holds the signing state of one stateful key: the number of the
// first one-time leaf that nobody has reserved, and the identity of the key it
// belongs to. It is used by this package and by the xmss package.
//
// Signing twice with one leaf lets an attacker forge signatures, so an
// implementation must guarantee all of the following:
//
//   - CompareAndSwap is atomic across every goroutine, process and machine
//     that can reach the same state: of two calls with the same old value, at
//     most one succeeds.
//   - When CompareAndSwap returns true, the new value is on stable storage and
//     survives a crash or power failure. When it cannot promise that, it
//     returns false or an error.
//   - The stored value never goes backwards, not by a restore from backup,
//     a snapshot or a lagging replica either.
//   - Load returns an error if the state is missing or unreadable. It must not
//     invent a fresh state. Only the code that creates a new key writes the
//     initial one: a zero owner and leaf 0.
//
// A transactional database does this with one statement, for example
// "UPDATE ... SET owner = ?, next = ? WHERE next = ? AND owner IN (zero, ?)".
// Report true when the row matched, even if nothing in it changed: some
// databases count only changed rows unless told otherwise.
type Store interface {
	// Load returns the owner, zero if no key has claimed the state yet, and
	// the first unreserved leaf.
	Load() (owner [32]byte, next uint64, err error)
	// CompareAndSwap stores owner and next, and reports true, only if the
	// stored leaf number is old and the stored owner is zero or owner.
	CompareAndSwap(owner [32]byte, old, next uint64) (bool, error)
}

// The errors of stateful signing.
var (
	// ErrExhausted means the key has used all its one-time signatures. It
	// matches onecrypto.ErrLimit.
	ErrExhausted = hbsstate.ErrExhausted
	// ErrState means the state store failed, is damaged, belongs to another key
	// or went backwards, so nothing was signed. It matches onecrypto.ErrPolicy.
	ErrState = hbsstate.ErrState
)

// VolatileStore is a [Store] in memory. It is for tests and for keys that live no
// longer than the process: a key made again from the same seed with a new
// VolatileStore reuses leaves, which breaks the key. The zero value starts at
// leaf 0.
type VolatileStore struct {
	mu    sync.Mutex
	owner [32]byte
	next  uint64
}

// NewVolatileStore returns a store whose first unreserved leaf is next.
func NewVolatileStore(next uint64) *VolatileStore { return &VolatileStore{next: next} }

// Load implements [Store].
func (s *VolatileStore) Load() ([32]byte, uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.owner, s.next, nil
}

// CompareAndSwap implements [Store].
func (s *VolatileStore) CompareAndSwap(owner [32]byte, old, next uint64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.next != old || s.owner != ([32]byte{}) && s.owner != owner {
		return false, nil
	}
	s.owner, s.next = owner, next
	return true, nil
}

// FileStore is a [Store] in a small file on a local disk. Goroutines and
// processes may share the file: each operation locks it (flock on Unix, an
// exclusive open on Windows). Do not put it on a network file system, whose
// locks and flushes cannot be relied on, and never restore it from a backup.
//
// The file holds two checksummed copies of the state, written and flushed one
// after the other, so a write torn by a crash leaves a readable copy. If
// neither copy is readable the store fails; it never starts again from zero.
type FileStore struct{ path string }

const (
	recordSize = 80
	fileSize   = 2 * recordSize
)

var magic = []byte("HBSSTAT1")

// CreateFileStore creates the state file of a new key, at leaf 0. It fails if
// the file exists. Call it once, when the key is made; afterwards use
// [OpenFileStore].
func CreateFileStore(path string) (*FileStore, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, errs.Wrap(ErrState, "lms: creating the state file", err)
	}
	r := record([32]byte{}, 0)
	_, err = f.Write(append(bytes.Clone(r), r...))
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = syncDir(filepath.Dir(path))
	}
	if err != nil {
		return nil, errs.Wrap(ErrState, "lms: creating the state file", err)
	}
	return &FileStore{path}, nil
}

// OpenFileStore opens an existing state file.
func OpenFileStore(path string) (*FileStore, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	s := &FileStore{path}
	if _, _, err := s.Load(); err != nil {
		return nil, err
	}
	return s, nil
}

func record(owner [32]byte, next uint64) []byte {
	r := append(make([]byte, 0, recordSize), magic...)
	r = append(r, owner[:]...)
	r = binary.BigEndian.AppendUint64(r, next)
	sum := sha256.Sum256(r)
	return append(r, sum[:]...)
}

// read returns the higher of the readable copies: the value never goes down, so
// it is the newer one.
func read(f *os.File) (owner [32]byte, next uint64, err error) {
	b := make([]byte, fileSize+1)
	n, err := f.ReadAt(b, 0)
	if err != nil && err != io.EOF {
		return owner, 0, err
	}
	found := false
	for i := 0; n <= fileSize && i+recordSize <= n; i += recordSize {
		r := b[i : i+recordSize]
		sum := sha256.Sum256(r[:recordSize-sha256.Size])
		if !bytes.HasPrefix(r, magic) || !bytes.Equal(sum[:], r[recordSize-sha256.Size:]) {
			continue
		}
		v := binary.BigEndian.Uint64(r[40:])
		if !found || v >= next {
			found, next, owner = true, v, [32]byte(r[8:40])
		}
	}
	if !found {
		return owner, 0, errs.New(errs.ErrFormat, "lms: the state file is damaged")
	}
	return owner, next, nil
}

// Load implements [Store].
func (s *FileStore) Load() (owner [32]byte, next uint64, err error) {
	f, err := openLocked(s.path)
	if err != nil {
		return owner, 0, errs.Wrap(ErrState, "lms: opening the state file", err)
	}
	defer f.Close()
	owner, next, err = read(f)
	if err != nil {
		return owner, 0, errs.Wrap(ErrState, "lms: reading the state file", err)
	}
	return owner, next, nil
}

// CompareAndSwap implements [Store].
func (s *FileStore) CompareAndSwap(owner [32]byte, old, next uint64) (swapped bool, err error) {
	f, err := openLocked(s.path)
	if err != nil {
		return false, errs.Wrap(ErrState, "lms: opening the state file", err)
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			swapped, err = false, errs.Wrap(ErrState, "lms: closing the state file", cerr)
		}
	}()
	have, stored, err := read(f)
	if err != nil {
		return false, errs.Wrap(ErrState, "lms: reading the state file", err)
	}
	if stored != old || next < old || have != ([32]byte{}) && have != owner {
		return false, nil
	}
	r := record(owner, next)
	// One copy is flushed before the other is touched.
	for i := range 2 {
		if _, err := f.WriteAt(r, int64(i*recordSize)); err != nil {
			return false, errs.Wrap(ErrState, "lms: writing the state file", err)
		}
		if err := f.Sync(); err != nil {
			return false, errs.Wrap(ErrState, "lms: flushing the state file", err)
		}
	}
	return true, nil
}
