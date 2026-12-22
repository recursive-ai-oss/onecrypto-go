package openpgp

import (
	"bufio"
	"bytes"
	"io"
	"strings"

	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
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
	signed, list, err := v.cleartext(msg)
	if err != nil {
		return nil, err
	}
	var ds digests
	for _, p := range list {
		if p.sig.Type == packet.SigBinary {
			p.sig = &packet.Signature{Version: p.sig.Version, Type: packet.SigStandalone}
		}
		if err := v.start(&ds, p); err != nil {
			return nil, err
		}
	}
	for _, w := range ds.writers {
		w.Write(signed)
	}
	result := &Result{}
	if err := v.conclude(result, list, []byte{'t', 0, 0, 0, 0, 0}); err != nil {
		return result, err
	}
	_, err = dst.Write(signed)
	return result, err
}

// SplitCleartext takes a cleartext signed message apart without verifying
// anything: it returns the text as [VerifyCleartext] writes it and the
// signatures of the block, those of unknown versions left out. The zero Limits
// means the defaults. Nothing returned is to be believed.
func SplitCleartext(msg io.Reader, l policy.Limits) (text []byte, signatures []*packet.Signature, err error) {
	v := newVerifier(nil)
	v.limits = l.WithDefaults()
	text, list, err := v.cleartext(msg)
	if err != nil {
		return nil, nil, err
	}
	for _, p := range list {
		signatures = append(signatures, p.sig)
	}
	return text, signatures, nil
}

// cleartext reads the framework: the text in the form that is signed, and the
// signatures after it.
func (v *verifier) cleartext(msg io.Reader) ([]byte, []*pending, error) {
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
		return nil, nil, err
	}
	if trim(l) != clearHeader {
		return nil, nil, bad
	}
	for {
		if l, err = line(); err != nil {
			return nil, nil, err
		}
		if trim(l) == "" {
			break
		}
		if !strings.HasPrefix(l, "Hash: ") {
			return nil, nil, bad
		}
	}
	var text bytes.Buffer
	for {
		if l, err = line(); err != nil {
			return nil, nil, err
		}
		if trim(l) == clearSignature {
			break
		}
		if strings.HasPrefix(l, "-") {
			rest, ok := strings.CutPrefix(l, "- ")
			if !ok {
				return nil, nil, bad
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
		return nil, nil, err
	}
	if block.Type != packet.ArmorSignature {
		return nil, nil, bad
	}
	list, err := v.signatures(&boundedReader{r: block, left: int64(v.limits.MaxMessageOverhead)})
	if err != nil {
		return nil, nil, err
	}
	// The signed form ends its lines in CR LF, and the last line not at all.
	return bytes.TrimSuffix(text.Bytes(), []byte{'\n'}), list, nil
}
