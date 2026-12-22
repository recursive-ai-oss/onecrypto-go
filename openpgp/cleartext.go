package openpgp

import (
	"bufio"
	"bytes"
	"io"
	"strings"

	"recursiveai.org/go/onecrypto/openpgp/packet"
)

const (
	clearHeader    = "-----BEGIN PGP SIGNED MESSAGE-----"
	clearSignature = "-----BEGIN PGP SIGNATURE-----"
)

// VerifyCleartext verifies a message of the cleartext signature framework
// (RFC 9580 7) and writes the signed text to dst, with LF line ends, without
// the white space at line ends and without the final line break, none of which
// signatures cover.
//
// The whole text is held in memory, up to the policy's MaxContentSize, and is
// written only when the error is nil. Anything before the message or after its
// signature is refused, as are armor headers other than Hash. The error is
// otherwise as for Verify.
func VerifyCleartext(dst io.Writer, msg io.Reader, opts *VerifyOptions) (*Result, error) {
	v := newVerifier(opts)
	br := bufio.NewReader(msg)
	bad := malformed("cleartext signed message")
	size := int64(0)
	// line returns the next line with its ending, within the size limit.
	line := func() (string, error) {
		var b []byte
		for {
			part, err := br.ReadSlice('\n')
			if size += int64(len(part)); size > v.limits.MaxContentSize {
				return "", limited("content size")
			}
			b = append(b, part...)
			if err == bufio.ErrBufferFull {
				continue
			}
			if err != nil && (err != io.EOF || len(b) == 0) {
				if err == io.EOF {
					return "", bad
				}
				return "", err
			}
			return string(b), nil
		}
	}
	trim := func(s string) string { return strings.TrimRight(s, " \t\r\n") }

	l, err := line()
	if err != nil {
		return nil, err
	}
	if trim(l) != clearHeader {
		return nil, bad
	}
	for {
		if l, err = line(); err != nil {
			return nil, err
		}
		if trim(l) == "" {
			break
		}
		if !strings.HasPrefix(l, "Hash: ") {
			return nil, bad
		}
	}
	var text bytes.Buffer
	for {
		if l, err = line(); err != nil {
			return nil, err
		}
		if trim(l) == clearSignature {
			break
		}
		if strings.HasPrefix(l, "-") {
			rest, ok := strings.CutPrefix(l, "- ")
			if !ok {
				return nil, bad
			}
			l = rest
		}
		text.WriteString(trim(l))
		text.WriteByte('\n')
	}
	// The signature block, with its first line, and nothing but white space
	// after it.
	armor := io.MultiReader(strings.NewReader(clearSignature+"\n"), br)
	block, err := packet.NewArmorReader(armor, &packet.ArmorOptions{Strict: true})
	if err != nil {
		return nil, err
	}
	if block.Type != packet.ArmorSignature {
		return nil, bad
	}
	list, err := v.signatures(&boundedReader{r: block, left: int64(v.limits.MaxMessageOverhead)})
	if err != nil {
		return nil, err
	}
	// The signed form ends its lines in CR LF, and the last line not at all.
	signed := bytes.TrimSuffix(text.Bytes(), []byte{'\n'})
	for _, p := range list {
		if p.sig.Type == packet.SigBinary {
			p.sig = &packet.Signature{Version: p.sig.Version, Type: packet.SigStandalone}
		}
		p.start()
		p.Write(signed)
	}
	result := &Result{}
	if err := v.conclude(result, list, []byte{'t', 0, 0, 0, 0, 0}); err != nil {
		return result, err
	}
	_, err = dst.Write(signed)
	return result, err
}
