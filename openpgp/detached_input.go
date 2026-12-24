package openpgp

import (
	"bufio"
	"bytes"
	"io"
	"strings"

	"recursiveai.org/go/onecrypto/openpgp/packet"
)

const (
	signatureHeader = "-----BEGIN " + packet.ArmorSignature + "-----"
	publicKeyHeader = "-----BEGIN " + packet.ArmorPublicKey + "-----"
)

// detachedSignatures reads a detached signature: binary signature packets, or
// PGP SIGNATURE armored blocks, whose signatures make one list. keys counts the
// public key blocks after a signature, which are passed over.
func (v *verifier) detachedSignatures(r io.Reader) (list []*pending, keys int, err error) {
	br := bufio.NewReader(r)
	first, err := br.Peek(1)
	if err != nil && err != io.EOF {
		return nil, 0, err
	}
	if err == io.EOF || first[0]&0x80 != 0 {
		list, err = v.signatures(br)
		return list, 0, err
	}
	// The armor reader passes over what precedes a block, the header of a
	// cleartext signed message included, so the header lines are judged here.
	set := signatureSet{budget: v.limits.MaxMessageOverhead}
	for blocks := 0; ; {
		line, err := startOfLine(br)
		if err == io.EOF {
			if blocks == 0 {
				return nil, 0, malformed("signature: no armored block")
			}
			return set.list, keys, nil
		}
		if err != nil {
			return nil, 0, err
		}
		if line == publicKeyHeader && blocks > 0 {
			keys++ // senders append their key; it is no text that looks signed
			continue
		}
		if line != signatureHeader {
			if blockHeader(line) {
				return nil, 0, malformed("signature: an armored block other than PGP SIGNATURE")
			}
			continue
		}
		armor, err := packet.NewArmorReader(io.MultiReader(strings.NewReader(signatureHeader+"\n"), lineReader{br}), nil)
		if err != nil {
			return nil, 0, err
		}
		before := len(set.list)
		if err := v.addSignatures(&set, armor); err != nil {
			return nil, 0, err
		}
		if len(set.list) == before {
			if blocks == 0 {
				return nil, 0, ErrNoSignatures
			}
			return nil, 0, malformed("signature: an armored block without a signature")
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
// header lines are short. A NUL ends the text of a line, as it does for
// programs that hold it as a C string.
func startOfLine(r *bufio.Reader) (string, error) {
	ended := false
	text := func(b []byte) []byte {
		if i := bytes.IndexByte(b, 0); i >= 0 {
			b, ended = b[:i], true
		}
		return b
	}
	part, err := r.ReadSlice('\n')
	line := string(bytes.TrimRight(text(part), " \t\r\n"))
	read := len(part) > 0
	for err == bufio.ErrBufferFull {
		part, err = r.ReadSlice('\n')
		if !ended && len(bytes.TrimLeft(text(part), " \t\r\n")) > 0 {
			line, ended = "", true
		}
	}
	if err == io.EOF && read {
		err = nil
	}
	return line, err
}
