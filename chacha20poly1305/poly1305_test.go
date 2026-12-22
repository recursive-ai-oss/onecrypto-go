package chacha20poly1305

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

// The vectors reach the carries and the final reduction that random input
// practically never does.
func TestPoly1305RFC8439(t *testing.T) {
	f, err := os.Open("testdata/rfc8439-poly1305.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	count := 0
	for s := bufio.NewScanner(f); s.Scan(); {
		if strings.HasPrefix(s.Text(), "#") {
			continue
		}
		var v [][]byte
		for _, field := range strings.Fields(s.Text()) {
			b, err := hex.DecodeString(field)
			if err != nil {
				t.Fatal(err)
			}
			v = append(v, b)
		}
		var p poly1305
		p.init((*[32]byte)(append(bytes.Clone(v[0]), v[1]...)))
		p.update(v[2])
		var tag [16]byte
		p.sum(&tag)
		if !bytes.Equal(tag[:], v[3]) {
			t.Errorf("vector %d: tag %x, want %x", count+5, tag, v[3])
		}
		count++
	}
	if count != 7 {
		t.Fatalf("%d vectors", count)
	}
}
