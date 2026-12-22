package wycheproof

import (
	"bytes"
	"crypto/cipher"
	"testing"
)

// RunAEAD checks an authenticated encryption mode against the file at path. new
// returns the mode for a key and sizes, or an error if it refuses them.
func RunAEAD(t *testing.T, path string, new func(key []byte, nonceSize, tagSize int) (cipher.AEAD, error)) {
	t.Helper()
	var file AEAD
	Load(t, path, &file)
	ran := 0
	for _, g := range file.TestGroups {
		for _, v := range g.Tests {
			ran++
			valid := v.Result == "valid"
			a, err := new(v.Key, len(v.IV), g.TagSize/8)
			if err != nil {
				if valid {
					t.Errorf("tcId %d: refused: %v", v.ID, err)
				}
				continue
			}
			sealed := append(append([]byte{}, v.CT...), v.Tag...)
			got, err := a.Open(nil, v.IV, sealed, v.AAD)
			switch {
			case valid && (err != nil || !bytes.Equal(got, v.Msg)):
				t.Errorf("tcId %d: Open: %v", v.ID, err)
			case v.Result == "invalid" && err == nil:
				t.Errorf("tcId %d: invalid input was accepted", v.ID)
			}
			if !valid {
				continue
			}
			if got := a.Seal(nil, v.IV, v.Msg, v.AAD); !bytes.Equal(got, sealed) {
				t.Errorf("tcId %d: Seal differs", v.ID)
			}
		}
	}
	if ran == 0 {
		t.Fatal("no vectors")
	}
}
