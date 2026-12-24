package openpgp

import (
	"bufio"
	"bytes"
	"io"
	"strings"

	"recursiveai.org/go/onecrypto/openpgp/packet"
)

const signatureHeader = "-----BEGIN " + packet.ArmorSignature + "-----"

// signatureInput returns the packets of a detached signature, binary or in PGP
// SIGNATURE armor. After armor, rest is what follows the block once in has been
// read to its end.
func signatureInput(r io.Reader) (in io.Reader, rest *bufio.Reader, err error) {
	br := bufio.NewReader(r)
	first, err := br.Peek(1)
	if err != nil && err != io.EOF {
		return nil, nil, err
	}
	if err == io.EOF || first[0]&0x80 != 0 {
		return br, nil, nil
	}
	// The armor reader passes over what precedes a block, the header of a
	// cleartext signed message included, so the header lines are judged here.
	for {
		line, err := startOfLine(br)
		if err == io.EOF {
			return nil, nil, malformed("signature: no armored block")
		}
		if err != nil {
			return nil, nil, err
		}
		if line == signatureHeader {
			break
		}
		if blockHeader(line) {
			return nil, nil, malformed("signature: not a PGP SIGNATURE block")
		}
	}
	rest = bufio.NewReader(io.MultiReader(strings.NewReader(signatureHeader+"\n"), br))
	armor, err := packet.NewArmorReader(rest, nil)
	if err != nil {
		return nil, nil, err
	}
	return armor, rest, nil
}

// noOtherBlock reads what follows a signature block and refuses a block of
// another kind, which would be taken for something that was verified.
func noOtherBlock(r *bufio.Reader) error {
	for {
		line, err := startOfLine(r)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if line != signatureHeader && blockHeader(line) {
			return malformed("signature: another armored block beside the signature")
		}
	}
}

func blockHeader(line string) bool {
	return strings.HasPrefix(line, "-----BEGIN PGP ") && strings.HasSuffix(line, "-----") ||
		strings.TrimSpace(strings.TrimPrefix(line, "\ufeff")) == clearHeader
}

// startOfLine reads one line of any length and returns its beginning, without
// trailing white space: enough to tell a header line, which is short.
func startOfLine(r *bufio.Reader) (string, error) {
	part, err := r.ReadSlice('\n')
	line := string(bytes.TrimRight(part, " \t\r\n"))
	long := err == bufio.ErrBufferFull
	for err == bufio.ErrBufferFull {
		_, err = r.ReadSlice('\n')
	}
	if long {
		line = ""
	}
	if err == io.EOF && (len(part) > 0 || long) {
		err = nil
	}
	return line, err
}
