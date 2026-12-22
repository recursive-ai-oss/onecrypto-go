package pemutil

import (
	"testing"
)

func TestText(t *testing.T) {
	const block = "-----BEGIN X-----\nAAAA\n-----END X-----\n"
	// One SEQUENCE from end to end, every octet of it printable.
	body := "\nA\n" + block
	printable := "0" + string(rune(len(body))) + body
	for in, text := range map[string]bool{
		block:                                true,
		"\ufeff" + block:                     true,
		"Bag Attributes\r\n\tx: é\n" + block: true,
		"0 a comment\n" + block:              true,
		"0\x82\x01\x00\x02\x01\n" + block:    false,
		"\x00\n" + block:                     false,
		printable:                            false,
		"no block":                           false,
	} {
		if got := Text([]byte(in)) != nil; got != text {
			t.Errorf("%q: text %v", in, got)
		}
	}
}

func FuzzText(f *testing.F) {
	f.Add([]byte("0\x03\x02\x01\x00\n-----BEGIN X-----\n-----END X-----\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if text := Text(data); text != nil && len(text) != len(data) {
			t.Fatal("not the whole file")
		}
		Decode(data)
	})
}
