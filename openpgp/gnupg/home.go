package gnupg

import (
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"math"
	"os"
	"strings"

	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/packet"
)

const keyDir = "private-keys-v1.d"

// Home is what a GnuPG home directory holds, read once.
type Home struct {
	// Certificates are those of pubring.kbx, or without one of pubring.gpg.
	Certificates openpgp.Keyring
	// KeyFiles are the private key files by name without ".key", which is
	// the key's keygrip.
	KeyFiles map[string]*KeyFile
	// TrustDB is nil when the home has no trust database.
	TrustDB *TrustDB
}

// OpenHome reads a GnuPG home from fsys. Public keys kept by keyboxd (in
// public-keys.d) are not read.
func OpenHome(fsys fs.FS, l Limits) (*Home, error) {
	l = l.withDefaults()
	h := &Home{KeyFiles: map[string]*KeyFile{}}
	read := func(name string, size int64) ([]byte, error) {
		// Opening a pipe would block, and a device would never end.
		if info, err := fs.Stat(fsys, name); err != nil {
			return nil, err
		} else if !info.Mode().IsRegular() {
			return nil, malformed("home: not a regular file")
		}
		f, err := fsys.Open(name)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, min(size, math.MaxInt64-1)+1))
		if err != nil {
			return nil, err
		}
		if int64(len(b)) > size {
			return nil, limited("file size")
		}
		return b, nil
	}
	data, err := read("pubring.kbx", l.OpenPGP.MaxContentSize)
	switch {
	case err == nil:
		box, err := ParseKeybox(data, l)
		if err != nil {
			return nil, err
		}
		if h.Certificates, err = box.Certificates(l); err != nil {
			return nil, err
		}
	case errors.Is(err, fs.ErrNotExist):
		data, err = read("pubring.gpg", l.OpenPGP.MaxContentSize)
		if errors.Is(err, fs.ErrNotExist) {
			break
		}
		if err != nil {
			return nil, err
		}
		ring, err := ParseKeyring(data, l)
		if err != nil {
			return nil, err
		}
		h.Certificates = ring.Certificates
	default:
		return nil, err
	}

	switch data, err = read("trustdb.gpg", int64(l.MaxTrustRecords)*trustRecordSize); {
	case err == nil:
		if h.TrustDB, err = ParseTrustDB(data, l); err != nil {
			return nil, err
		}
	case !errors.Is(err, fs.ErrNotExist):
		return nil, err
	}

	entries, err := fs.ReadDir(fsys, keyDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, e := range entries {
		grip, ok := strings.CutSuffix(e.Name(), ".key")
		if !ok || e.IsDir() || len(grip) != 40 {
			continue
		}
		if _, err := hex.DecodeString(grip); err != nil {
			continue
		}
		if len(h.KeyFiles) >= l.MaxKeyFiles {
			return nil, limited("key file count")
		}
		data, err := read(keyDir+"/"+e.Name(), int64(l.MaxKeyFileSize))
		if err != nil {
			return nil, err
		}
		if h.KeyFiles[grip], err = ParseKeyFile(data, l); err != nil {
			return nil, err
		}
	}
	return h, nil
}

// OpenHomeDir is OpenHome of a directory.
func OpenHomeDir(dir string, l Limits) (*Home, error) {
	return OpenHome(os.DirFS(dir), l)
}

// Bytes returns the file as read. It holds the secret key, protected or not.
func (f *KeyFile) Bytes() []byte { return f.data }

// SecretKeys finds, for each key of the certificates that has one, its private
// key file. The result is indexed by the key's fingerprint as a string of
// octets.
func (h *Home) SecretKeys() map[string]*KeyFile {
	// Index the files by public value first, so that the cost does not grow
	// with keys times files.
	byValue := map[string]*KeyFile{}
	value := func(b []byte) string {
		for len(b) > 0 && b[0] == 0 {
			b = b[1:]
		}
		if (len(b) == 33 || len(b) == 57 || len(b) == 58) && b[0] == 0x40 {
			b = b[1:]
		}
		return string(b)
	}
	for _, f := range h.KeyFiles {
		_, n, q := f.public()
		for _, v := range [][]byte{n, q} {
			if v != nil {
				byValue[value(v)] = f
			}
		}
	}
	out := map[string]*KeyFile{}
	for _, c := range h.Certificates {
		for _, k := range c.Keys() {
			v := k.Public.Raw
			if len(k.Public.MPIs) > 0 {
				v = k.Public.MPIs[0].Bytes
			}
			if f := byValue[value(v)]; f != nil && f.matches(k.Public) {
				out[string(k.Fingerprint())] = f
			}
		}
	}
	return out
}

// KeyFile returns the private key file of the public key, or nil.
func (h *Home) KeyFile(k *packet.PublicKey) *KeyFile {
	for _, f := range h.KeyFiles {
		if f.matches(k) {
			return f
		}
	}
	return nil
}
