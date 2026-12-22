package gnupg

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// OwnerTrust is how far the owner of a trust database relies on a key's owner
// to certify others. It is GnuPG's value: the low four bits are the level.
type OwnerTrust uint8

// The levels.
const (
	TrustUnknown   OwnerTrust = 0
	TrustUndefined OwnerTrust = 2
	TrustNever     OwnerTrust = 3
	TrustMarginal  OwnerTrust = 4
	TrustFull      OwnerTrust = 5
	TrustUltimate  OwnerTrust = 6
)

// Level returns the value without GnuPG's flag bits.
func (t OwnerTrust) Level() OwnerTrust { return t & 0x0f }

// TrustEntry is the owner trust of one key.
type TrustEntry struct {
	// Fingerprint names the key: 20 octets for version 4. For a longer
	// fingerprint GnuPG records 20 octets of it.
	Fingerprint []byte
	Value       OwnerTrust
}

// ParseOwnerTrust reads the text "gpg --export-ownertrust" writes.
func ParseOwnerTrust(text []byte, l Limits) ([]TrustEntry, error) {
	l = l.withDefaults()
	var out []TrustEntry
	for lines := 0; len(text) > 0; lines++ {
		if lines >= l.MaxLines {
			return nil, limited("owner trust line")
		}
		line := text
		if i := bytes.IndexByte(text, '\n'); i >= 0 {
			line, text = text[:i], text[i+1:]
		} else {
			text = nil
		}
		s := strings.TrimSpace(string(line[:min(len(line), 128)]))
		if s == "" || s[0] == '#' {
			continue
		}
		bad := malformed("owner trust line")
		f := strings.Split(s, ":")
		if len(line) > 128 || len(f) != 3 || f[2] != "" || len(f[0]) != 40 && len(f[0]) != 64 {
			return nil, bad
		}
		fpr, err := hex.DecodeString(f[0])
		if err != nil {
			return nil, bad
		}
		v, err := strconv.ParseUint(f[1], 10, 8)
		if err != nil {
			return nil, bad
		}
		out = append(out, TrustEntry{fpr, OwnerTrust(v)})
	}
	return out, nil
}

// FormatOwnerTrust writes entries as "gpg --import-ownertrust" reads them.
func FormatOwnerTrust(entries []TrustEntry) []byte {
	var b bytes.Buffer
	for _, e := range entries {
		fmt.Fprintf(&b, "%X:%d:\n", e.Fingerprint, e.Value)
	}
	return b.Bytes()
}
