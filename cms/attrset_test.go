package cms

import (
	"bytes"
	"testing"

	"recursiveai.org/go/onecrypto/der"
)

// isAttributeSetDER says the same as attrSetDetector for DER input, by parsing
// the whole of it.
func isAttributeSetDER(data []byte) bool {
	e, err := der.Options{DER: true}.Decode(data)
	if err != nil || !e.IsUniversal(der.TagSet) {
		return false
	}
	attrs, err := e.Children()
	if err != nil {
		return false
	}
	var messageDigest bool
	for _, a := range attrs {
		f, err := a.Children()
		if err != nil || !a.IsUniversal(der.TagSequence) || len(f) == 0 || !f[0].IsUniversal(der.TagOID) {
			return false
		}
		messageDigest = messageDigest || bytes.Equal(f[0].Content, encodedMessageDigest)
	}
	return messageDigest
}

func FuzzAttrSetDetector(f *testing.F) {
	attribute := func(b *der.Builder, last byte) {
		b.Sequence(func(b *der.Builder) {
			b.Primitive(der.ClassUniversal, der.TagOID, append(encodedMessageDigest[:8:8], last))
			b.Set(func(b *der.Builder) { b.OctetString(make([]byte, 200)) })
		})
	}
	var b der.Builder
	b.Set(func(b *der.Builder) { attribute(b, 3); attribute(b, 4); attribute(b, 5) })
	set, err := b.Bytes()
	if err != nil {
		f.Fatal(err)
	}
	if !isAttributeSetDER(set) {
		f.Fatal("seed is not an attribute set")
	}
	f.Add(set)
	f.Add(set[:len(set)-1])
	f.Add([]byte{0x31, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		var whole, pieces attrSetDetector
		whole.Write(data)
		for i := range data {
			pieces.Write(data[i : i+1])
		}
		if whole.found() != pieces.found() {
			t.Fatal("the split changes the answer")
		}
		if isAttributeSetDER(data) && !whole.found() {
			t.Fatal("attribute set not recognised")
		}
	})
}

func TestAttrSetDetector(t *testing.T) {
	// SEQUENCE { contentType, SET {} }, SEQUENCE { messageDigest, SET {} }
	attr := func(last byte) []byte {
		return append([]byte{0x30, 13, 6, 9}, append(append(encodedMessageDigest[:8:8], last), 0x31, 0)...)
	}
	both := append([]byte{0x31, 30}, append(attr(3), attr(4)...)...)
	for name, c := range map[string]struct {
		data []byte
		want bool
	}{
		"both":         {both, true},
		"long lengths": {append([]byte{0x31, 0x82, 0, 30}, both[2:]...), true},
		"one":          {append([]byte{0x31, 15}, attr(3)...), false},
		// What a countersignature signs has no content type.
		"digest only":    {append([]byte{0x31, 15}, attr(4)...), true},
		"trailing":       {append(bytes.Clone(both), 0), false},
		"truncated":      {both[:len(both)-1], false},
		"not a set":      {append([]byte{0x30}, both[1:]...), false},
		"indefinite":     {append(append([]byte{0x31, 0x80}, both[2:]...), 0, 0), false},
		"empty":          {nil, false},
		"attribute long": {[]byte{0x31, 4, 0x30, 9, 6, 1}, false},
	} {
		var d attrSetDetector
		d.Write(c.data)
		if d.found() != c.want {
			t.Error(name, d.found())
		}
	}
}
