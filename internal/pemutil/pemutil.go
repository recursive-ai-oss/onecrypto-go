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
