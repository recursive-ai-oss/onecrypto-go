package pkix

import (
	"runtime"
	"testing"

	"recursiveai.org/go/onecrypto/der"
)

// A SEQUENCE of two fields is refused at its third, before the rest is read.
func TestFixedSequencesAreBounded(t *testing.T) {
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		for range 500000 {
			b.Null()
		}
	})
	data, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	e, err := der.Options{MaxElements: 1 << 21}.Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	for name, parse := range map[string]func() error{
		"algorithm identifier": func() error { _, err := ParseAlgorithmIdentifier(e); return err },
		"public key":           func() error { _, err := publicKeyOf(e); return err },
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		err := parse()
		runtime.ReadMemStats(&after)
		if err == nil || after.TotalAlloc-before.TotalAlloc > 1<<16 {
			t.Error(name, err, after.TotalAlloc-before.TotalAlloc)
		}
	}
}
