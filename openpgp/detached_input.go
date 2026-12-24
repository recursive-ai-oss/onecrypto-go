package openpgp

import (
	"bufio"
	"bytes"
	"io"
	"strings"

	"recursiveai.org/go/onecrypto/openpgp/packet"
)

const signatureHeader = "-----BEGIN " + packet.ArmorSignature + "-----"

// detachedSignatures reads a detached signature: binary signature packets, or
// PGP SIGNATURE armored blocks, whose signatures make one list.
func (v *verifier) detachedSignatures(r io.Reader) ([]*pending, error) {
	br := bufio.NewReader(r)
	first, err := br.Peek(1)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if err == io.EOF || first[0]&0x80 != 0 {
		return v.signatures(br)
	}
	// The armor reader passes over what precedes a block, the header of a
	// cleartext signed message included, so the header lines are judged here.
	set := signatureSet{budget: v.limits.MaxMessageOverhead}
	for blocks := 0; ; {
		line, err := startOfLine(br)
		if err == io.EOF {
			if blocks == 0 {
				return nil, malformed("signature: no armored block")
			}
			return set.list, nil
		}
		if err != nil {
			return nil, err
		}
		if line != signatureHeader {
			if blockHeader(line) {
				return nil, malformed("signature: an armored block other than PGP SIGNATURE")
			}
			continue
		}
		armor, err := packet.NewArmorReader(io.MultiReader(strings.NewReader(signatureHeader+"\n"), lineReader{br}), nil)
		if err != nil {
			return nil, err
		}
		before := len(set.list)
		if err := v.addSignatures(&set, armor); err != nil {
			return nil, err
		}
		if len(set.list) == before {
			if blocks == 0 {
				return nil, ErrNoSignatures
			}
			return nil, malformed("signature: an armored block without a signature")
		}
		blocks++
	}
}

// lineReader gives at most one line at each call. A buffered reader on top of
// it takes nothing beyond the line it is reading, so what follows an armored
// block stays in br.
type lineReader struct{ br *bufio.Reader }

func (l lineReader) Read(p []byte) (int, error) {
	if _, err := l.br.Peek(1); err != nil {
		return 0, err
	}
	b, err := l.br.Peek(min(len(p), l.br.Buffered()))
	if err != nil {
		return 0, err
	}
	if i := bytes.IndexByte(b, '\n'); i >= 0 {
		b = b[:i+1]
	}
	n := copy(p, b)
	_, err = l.br.Discard(n)
	return n, err
}

func blockHeader(line string) bool {
	return strings.HasPrefix(line, "-----BEGIN PGP ") && strings.HasSuffix(line, "-----") ||
		strings.TrimSpace(strings.TrimPrefix(line, "\ufeff")) == clearHeader
}

// startOfLine reads one line of any length and returns it without trailing
// white space, enough to tell a header line, however far it is padded. A line
// that goes on with more than white space past the buffer is returned empty:
// header lines are short.
func startOfLine(r *bufio.Reader) (string, error) {
	part, err := r.ReadSlice('\n')
	line := string(bytes.TrimRight(part, " \t\r\n"))
	read := len(part) > 0
	for err == bufio.ErrBufferFull {
		part, err = r.ReadSlice('\n')
		if len(bytes.TrimLeft(part, " \t\r\n")) > 0 {
			line = ""
			for err == bufio.ErrBufferFull {
				_, err = r.ReadSlice('\n')
			}
		}
	}
	if err == io.EOF && read {
		err = nil
	}
	return line, err
}
