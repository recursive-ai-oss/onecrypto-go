package der

import (
	"math/rand/v2"
	"testing"
)

// TestCheckOID compares the check the DER rules use with reading the value.
func TestCheckOID(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	alphabet := []byte{0x00, 0x01, 0x2a, 0x7f, 0x80, 0x81, 0x87, 0x8f, 0xff}
	for range 50000 {
		c := make([]byte, r.IntN(12))
		if r.IntN(200) == 0 {
			c = make([]byte, maxOIDLen-1+r.IntN(3))
		}
		for i := range c {
			if len(c) < 12 {
				c[i] = alphabet[r.IntN(len(alphabet))]
			}
		}
		e := Element{Class: ClassUniversal, Tag: TagOID, Content: c}
		oid, err := e.OID()
		check := e.checkOID()
		if (err == nil) != (check == nil) || err != nil && err.Error() != check.Error() {
			t.Fatalf("%x: %v and %v", c, err, check)
		}
		if err != nil {
			continue
		}
		var b Builder
		b.OID(oid)
		raw, err := b.Bytes()
		if err != nil {
			t.Fatalf("%x read as %v: %v", c, oid, err)
		}
		if again, err := (Options{}).Decode(raw); err != nil || string(again.Content) != string(c) {
			t.Fatalf("%x read as %v, written %x: %v", c, oid, raw, err)
		}
	}
}
