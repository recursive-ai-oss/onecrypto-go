// Package pemutil reads PEM blocks one at a time without passing over a
// damaged one, which encoding/pem.Decode does.
package pemutil

import (
	"bytes"
	"encoding/pem"

	"recursiveai.org/go/onecrypto/internal/errs"
)

var begin = []byte("-----BEGIN ")

// index returns the position of the next BEGIN line at or after from, or -1.
func index(data []byte, from int) int {
	for {
		i := bytes.Index(data[from:], begin)
		if i < 0 {
			return -1
		}
		i += from
		if i == 0 || data[i-1] == '\n' {
			return i
		}
		from = i + 1
	}
}

// Next returns the next block of data and what follows it. It returns a nil
// block and no error when no block begins in data, and an error matching
// onecrypto.ErrFormat when one begins and cannot be read.
func Next(data []byte) (*pem.Block, []byte, error) {
	i := index(data, 0)
	if i < 0 {
		return nil, nil, nil
	}
	end := index(data, i+len(begin))
	if end < 0 {
		end = len(data)
	}
	// The decoder sees one BEGIN line only, so it cannot skip to another.
	block, _ := pem.Decode(data[i:end])
	if block == nil {
		return nil, nil, errs.New(errs.ErrFormat, "onecrypto: malformed PEM block")
	}
	return block, data[end:], nil
}

// Text returns data when the PEM in it may be believed: the file is text up to
// its first block, as a PEM file with a comment or a dump before it is. For a
// binary file, a DER structure above all, it returns nil: a BEGIN line in there
// is part of somebody's field or content, not a block of the file. Whether a
// file is text or binary is decided here, once, for the whole of it.
func Text(data []byte) []byte {
	s := bytes.TrimPrefix(data, []byte("\ufeff"))
	first := 0
	if !bytes.HasPrefix(s, begin) {
		if first = bytes.Index(s, append([]byte{'\n'}, begin...)); first < 0 {
			return nil
		}
	}
	for _, c := range s[:first] {
		// Text holds no control characters but white space and the escape of a
		// terminal; the lengths, versions and tags of DER are full of them.
		if (c < 0x20 && (c < '\t' || c > '\r') && c != 0x1b) || c == 0x7f {
			return nil
		}
	}
	if sequence(s) {
		return nil
	}
	return data
}

// Decode is [pem.Decode] for the whole of a file: a binary file holds no block.
func Decode(data []byte) (*pem.Block, []byte) { return pem.Decode(Text(data)) }

// Sole returns the block of a file that is one PEM block with only white space
// around it: the form of a message that is used as a whole. A file with a
// damaged block, a second block, headers (RFC 7468 2 has none) or other text
// gives an error matching onecrypto.ErrFormat.
func Sole(data []byte) (*pem.Block, error) {
	s := bytes.TrimSpace(bytes.TrimPrefix(data, []byte("\ufeff")))
	// With one BEGIN line the decoder cannot skip a damaged block for another.
	if bytes.HasPrefix(s, begin) && bytes.Count(s, begin) == 1 {
		if b, rest := pem.Decode(s); b != nil && len(b.Headers) == 0 && len(bytes.TrimSpace(rest)) == 0 {
			return b, nil
		}
	}
	return nil, errs.New(errs.ErrFormat, "onecrypto: a PEM message file is one block with only white space around it; this one has a damaged block, another block, headers or other text")
}

// sequence reports whether data is one SEQUENCE from its first octet to its
// last, white space aside (X.690 8.1). It catches a DER file all of whose
// octets happen to be printable.
func sequence(data []byte) bool {
	if len(data) < 2 || data[0] != 0x30 {
		return false
	}
	if data[1] == 0x80 {
		return true
	}
	header, n := 2, int(data[1])
	if data[1] > 0x80 {
		octets := int(data[1] & 0x7f)
		if octets > 4 || len(data) < 2+octets {
			return false
		}
		header, n = 2+octets, 0
		for _, c := range data[2:header] {
			n = n<<8 | int(c)
		}
	}
	return n >= 0 && n <= len(data)-header && len(bytes.TrimLeft(data[header+n:], " \t\r\n\x00")) == 0
}
