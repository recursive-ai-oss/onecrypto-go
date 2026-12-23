package gnupg

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/openpgp"
)

// TrustRootName names the trust root of a certificate directory.
const TrustRootName = "trust-root"

const lockName = "writelock"

// CertDir is a shared certificate directory (draft-nwjw-openpgp-cert-d). A
// certificate is kept in a file named by its fingerprint. Nothing in the
// directory is trusted for being there: judge what is read.
//
// Readers take no lock and always see whole files; writers lock the directory,
// by the means the specification names: flock(2) on Unix systems and LockFile
// on Windows. A program that locks it in another way does not see the lock, nor
// is its own seen. On other systems the directory can only be read.
//
// Windows does not replace a file that is open, so there a write waits, for up
// to ten seconds, for readers of the certificate to close it.
type CertDir struct {
	dir    string
	limits Limits
}

// NewCertDir returns the store in the directory dir, which is made on the first
// insert.
func NewCertDir(dir string, l Limits) *CertDir {
	return &CertDir{dir: dir, limits: l.withDefaults()}
}

// DefaultCertDir returns the directory the specification names: $PGP_CERT_D,
// or pgp.cert.d under the platform's data directory.
func DefaultCertDir() (string, error) {
	if d := os.Getenv("PGP_CERT_D"); d != "" {
		return d, nil
	}
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" || runtime.GOOS == "ios" {
		d, err := os.UserConfigDir()
		return filepath.Join(d, "pgp.cert.d"), err
	}
	if d := os.Getenv("XDG_DATA_HOME"); d != "" {
		return filepath.Join(d, "pgp.cert.d"), nil
	}
	home, err := os.UserHomeDir()
	return filepath.Join(home, ".local", "share", "pgp.cert.d"), err
}

// StoredCert is one file of the directory.
type StoredCert struct {
	Data []byte
	// Tag changes when the file does: see [CertDir.GetIfChanged].
	Tag string
}

// path maps a name to its file. Only fingerprints in lower-case hex and the
// trust root are names, so that a name cannot leave the directory.
func (d *CertDir) path(name string) (string, error) {
	if name == TrustRootName {
		return filepath.Join(d.dir, name), nil
	}
	if !isFingerprint(name) {
		return "", malformed("certificate name")
	}
	return filepath.Join(d.dir, name[:2], name[2:]), nil
}

func isHex(s string) bool {
	return strings.Trim(s, "0123456789abcdef") == ""
}

func isFingerprint(s string) bool {
	return (len(s) == 32 || len(s) == 40 || len(s) == 64) && isHex(s)
}

func tag(info fs.FileInfo) string {
	return fmt.Sprintf("%x-%x", info.ModTime().UnixNano(), info.Size())
}

// Get returns the file of name, a fingerprint or [TrustRootName]. It returns an
// error matching fs.ErrNotExist when there is none.
func (d *CertDir) Get(name string) (StoredCert, error) {
	path, err := d.path(name)
	if err != nil {
		return StoredCert{}, err
	}
	// Refuse what is not a plain file before opening it: a pipe would block.
	if info, err := os.Stat(path); err != nil {
		return StoredCert{}, err
	} else if !info.Mode().IsRegular() {
		return StoredCert{}, malformed("certificate directory: not a regular file")
	}
	var f *os.File
	err = whileShared(context.Background(), 2*time.Second, func() (err error) {
		f, err = os.Open(path)
		return err
	})
	if err != nil {
		return StoredCert{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return StoredCert{}, err
	}
	max := d.limits.OpenPGP.MaxContentSize
	data, err := io.ReadAll(io.LimitReader(f, min(max, math.MaxInt64-1)+1))
	if err != nil {
		return StoredCert{}, err
	}
	if int64(len(data)) > max {
		return StoredCert{}, limited("stored certificate size")
	}
	return StoredCert{Data: data, Tag: tag(info)}, nil
}

// GetIfChanged is Get for a file whose tag is not the one given; changed is
// false, and the certificate empty, when it is.
func (d *CertDir) GetIfChanged(name, known string) (c StoredCert, changed bool, err error) {
	path, err := d.path(name)
	if err != nil {
		return StoredCert{}, false, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return StoredCert{}, false, err
	}
	if tag(info) == known {
		return StoredCert{}, false, nil
	}
	c, err = d.Get(name)
	return c, err == nil, err
}

// Names returns the fingerprints of the certificates stored, sorted. Other
// files, the trust root among them, are left out. A missing directory holds
// none.
func (d *CertDir) Names() ([]string, error) {
	top, err := os.ReadDir(d.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, sub := range top {
		if len(sub.Name()) != 2 || !isHex(sub.Name()) || !sub.IsDir() {
			continue
		}
		files, err := os.ReadDir(filepath.Join(d.dir, sub.Name()))
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			if name := sub.Name() + f.Name(); isFingerprint(name) && f.Type().IsRegular() {
				out = append(out, name)
			}
		}
	}
	slices.Sort(out)
	return out, nil
}

// Insert stores the public part of the certificate under its fingerprint,
// merged with the copy already there, and returns that name. Secret key data is
// never stored, nor are signatures marked as not to be exported (see
// [openpgp.Certificate.WithoutSecrets]); those already in the stored copy stay. It
// waits for the directory's lock until ctx is done.
func (d *CertDir) Insert(ctx context.Context, c *openpgp.Certificate) (string, error) {
	return d.insertPublic(ctx, c, (*openpgp.Certificate).WithoutSecrets)
}

// InsertWithLocal is [CertDir.Insert] storing also the signatures marked as not
// to be exported, such as local certifications. A directory written to with it
// should not be shared.
func (d *CertDir) InsertWithLocal(ctx context.Context, c *openpgp.Certificate) (string, error) {
	return d.insertPublic(ctx, c, (*openpgp.Certificate).WithoutSecretsWithLocal)
}

func (d *CertDir) insertPublic(ctx context.Context, c *openpgp.Certificate, part func(*openpgp.Certificate) (*openpgp.Certificate, error)) (string, error) {
	public, err := part(c)
	if err != nil {
		return "", err
	}
	name := hex.EncodeToString(public.Fingerprint())
	return name, d.insert(ctx, name, public)
}

// InsertTrustRoot stores the key as the trust root, secret key data included,
// merged with the trust root already there if it is the same key. Another key
// is refused with an error matching onecrypto.ErrWrongKey.
//
// On Windows no permissions are set on the file: who may read the secret key is
// decided by the access list the directory passes on.
func (d *CertDir) InsertTrustRoot(ctx context.Context, c *openpgp.Certificate) error {
	return d.insert(ctx, TrustRootName, c)
}

func (d *CertDir) insert(ctx context.Context, name string, c *openpgp.Certificate) error {
	path, err := d.path(name)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	unlock, err := lockFile(ctx, filepath.Join(d.dir, lockName))
	if err != nil {
		return err
	}
	defer unlock()
	mode := fs.FileMode(0o644)
	if name == TrustRootName {
		mode = 0o600
	}
	var over error // the merge's error, returned once its result is stored
	stored, err := d.Get(name)
	switch {
	case err == nil:
		ring, err := openpgp.ParseCertificates(stored.Data, d.limits.OpenPGP)
		if err != nil {
			return err
		}
		if len(ring) != 1 {
			return malformed("certificate directory: more than one certificate in a file")
		}
		merged, changed, err := Merge(ring[0], c)
		if !changed {
			return err
		}
		// Over the merge's bound, its revocations are stored all the same.
		c, over = merged, err
	case !errors.Is(err, fs.ErrNotExist):
		return err
	}
	var data bytes.Buffer
	if _, err := c.WriteSecretTo(&data); err != nil {
		return err
	}
	// A new file renamed into place: readers see the old one or the new one.
	var suffix [12]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(path), "_tmp-"+hex.EncodeToString(suffix[:]))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	defer os.Remove(tmp) // fails harmlessly after the rename
	_, err = f.Write(data.Bytes())
	err = errors.Join(err, f.Sync(), f.Close())
	if err != nil {
		return err
	}
	if err := whileShared(ctx, 10*time.Second, func() error { return os.Rename(tmp, path) }); err != nil {
		return err
	}
	return over
}

// Merge returns a copy of existing with what incoming, a copy of the same
// certificate, adds: user IDs, subkeys, signatures and secret data. changed
// reports whether it added anything. Neither argument is altered, and nothing
// added is trusted until it is judged.
//
// With an error matching onecrypto.ErrLimit, merged may still be returned, with
// changed set: it is existing with the revocations of incoming, as
// [openpgp.Certificate.Merge] describes. Keep and store it then, or the
// revocations are lost: [CertDir.Insert] stores it and returns the error.
func Merge(existing, incoming *openpgp.Certificate) (merged *openpgp.Certificate, changed bool, err error) {
	var before bytes.Buffer
	if _, err := existing.WriteSecretTo(&before); err != nil {
		return nil, false, err
	}
	limits := Limits{}.withDefaults().OpenPGP
	limits.MaxMPIBits, limits.MaxSubpackets, limits.MaxPacketSize = 1<<16, 1<<20, max(before.Len(), 1)
	ring, err := openpgp.ParseCertificates(before.Bytes(), limits)
	if err != nil {
		return nil, false, err
	}
	merged = ring[0]
	mergeErr := merged.Merge(incoming)
	if mergeErr != nil && !errors.Is(mergeErr, onecrypto.ErrLimit) {
		return nil, false, mergeErr
	}
	var after bytes.Buffer
	if _, err := merged.WriteSecretTo(&after); err != nil {
		return nil, false, err
	}
	changed = !bytes.Equal(before.Bytes(), after.Bytes())
	if mergeErr != nil && !changed {
		return nil, false, mergeErr
	}
	return merged, changed, mergeErr
}
