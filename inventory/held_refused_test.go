package inventory

import (
	"path/filepath"
	"testing"
)

func TestWriteAllOrNothing(t *testing.T) {
	dir := t.TempDir()
	f := &fixer{q: Request{Path: filepath.Join(dir, "a.pem"), Apply: true}}
	f.add("*", []byte("first"), false)
	f.add("/no/such/directory", []byte("second"), true)
	r, err := f.write()
	if err == nil || r != nil || len(entries(t, dir)) != 0 {
		t.Fatal(err, entries(t, dir))
	}
}
