package age

import (
	"bytes"
	"runtime"
	"testing"
)

// DecryptBytes allocates the content once and not much beside it, and returns
// none of it for a file that does not check.
func TestDecryptBytesAllocation(t *testing.T) {
	id, err := GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	plain := bytes.Repeat([]byte{7}, 4<<20)
	for _, armor := range []bool{false, true} {
		file, err := EncryptBytes(plain, []Recipient{id.Recipient()}, &EncryptOptions{Armor: armor})
		if err != nil {
			t.Fatal(err)
		}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		got, err := DecryptBytes(file, id)
		runtime.ReadMemStats(&after)
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatal(armor, err)
		}
		// The buffer is sized by the file. The armor reader allocates each
		// line besides, about as much again as the file.
		bound := len(file) + len(file)/8
		if armor {
			bound = len(file) * 5 / 2
		}
		if n := after.TotalAlloc - before.TotalAlloc; n > uint64(bound+1<<20) {
			t.Error(armor, n)
		}
		if got, err := DecryptBytes(file[:len(file)-100], id); got != nil || err == nil {
			t.Error(armor, "a cut file gave content", len(got), err)
		}
	}
}
