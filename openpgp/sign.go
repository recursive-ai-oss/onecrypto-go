package openpgp

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"hash"
	"io"
	"slices"
	"strings"

	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/ed448"
	"recursiveai.org/go/onecrypto/mldsa"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/slhdsa"
)

// DigestAlgorithm returns the digest the signer's signatures use, so that it
// can be named ahead of the data (the micalg of RFC 3156): Signer.Hash, or
// the default of the key. opts may be nil. Inside [Encrypt] the default is
// instead taken from the recipients' preferences.
func (s Signer) DigestAlgorithm(opts *SignOptions) (crypto.Hash, error) {
	o := signOptions(opts)
	r, err := signingKey(s, o.Time, o.Policy, o.Revokers)
	if err != nil {
		return 0, err
	}
	return r.hash, nil
}

// defaultDigest is the digest of new signatures by a key, of the strength of
// its curve.
func defaultDigest(pub crypto.PublicKey) crypto.Hash {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P384():
			return crypto.SHA384
		case elliptic.P521():
			return crypto.SHA512
		}
	case *brainpool.PublicKey:
		switch k.Curve().Size() {
		case 48:
			return crypto.SHA384
		case 64:
			return crypto.SHA512
		}
	case ed448.PublicKey:
		return crypto.SHA512
	case *pqVerifyKey:
		if k.pq.Parameters() == mldsa.MLDSA87() {
			return crypto.SHA512
		}
	case *slhdsa.PublicKey:
		if k.ParameterSet() == slhdsa.SHAKE_256s {
			return crypto.SHA512
		}
	}
	return crypto.SHA256
}

// MICAlg returns the micalg parameter of a PGP/MIME signature by these
// signers, such as "pgp-sha256" (RFC 3156 5). opts may be nil.
func MICAlg(opts *SignOptions, signers ...Signer) (string, error) {
	// The certificate of one signer may be a copy of another's.
	o := signOptions(opts)
	o.Revokers = slices.Clip(o.Revokers)
	if len(signers) > 1 {
		for _, s := range signers {
			if s.Certificate != nil {
				o.Revokers = append(o.Revokers, s.Certificate)
			}
		}
	}
	var names []string
	for _, s := range signers {
		h, err := s.DigestAlgorithm(&o)
		if err != nil {
			return "", err
		}
		n := "pgp-" + strings.ToLower(strings.Replace(h.String(), "SHA-", "sha", 1))
		if !strings.Contains(","+strings.Join(names, ",")+",", ","+n+",") {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return "", malformed("signer list: empty")
	}
	return strings.Join(names, ","), nil
}

// Sign writes an inline signed message of src to dst. The signatures are
// verified before they are written; when Sign returns an error, what was
// written to dst is not a signed message and must be thrown away.
func Sign(dst io.Writer, src io.Reader, signers []Signer, opts *SignOptions) error {
	o := signOptions(opts)
	list, err := resolveSigners(signers, &o, true)
	if err != nil {
		return err
	}
	return armored(dst, o.Armor, packet.ArmorMessage, anyLegacy(list), func(w io.Writer) error {
		return writeMessage(w, src, list, &o)
	})
}

// SignBytes is Sign for data in memory.
func SignBytes(data []byte, signers []Signer, opts *SignOptions) ([]byte, error) {
	var b bytes.Buffer
	if err := Sign(&b, bytes.NewReader(data), signers, opts); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// armored runs write on dst, or on an armor writer over it. legacy adds the
// CRC24 line: RFC 9580 6.1 forbids it for version 6 data, and GnuPG refuses
// older data without it when the base64 happens to need no padding.
func armored(dst io.Writer, armor bool, blockType string, legacy bool, write func(io.Writer) error) error {
	if !armor {
		return write(dst)
	}
	a, err := packet.NewArmorWriter(dst, blockType, &packet.ArmorWriterOptions{Checksum: legacy})
	if err != nil {
		return err
	}
	if err := write(a); err != nil {
		return err
	}
	return a.Close()
}

func anyLegacy(list []*signing) bool {
	return slices.ContainsFunc(list, func(s *signing) bool { return s.key.Public.Version < 6 })
}

// dataDigest is the digest of one signature of data being made.
type dataDigest struct {
	sig  *packet.Signature
	hash hash.Hash
	w    io.Writer
}

func newDataDigest(s *signing, o *SignOptions, typ packet.SignatureType) (*dataDigest, error) {
	sig, err := newSignature(s.key.Public, typ, s.id, o.Time, o.Rand)
	if err != nil {
		return nil, err
	}
	for _, to := range o.intended {
		// RFC 9580 5.2.3.36: critical in version 6 signatures.
		sig.Hashed = append(sig.Hashed, packet.Subpacket{Type: packet.SubIntendedRecipient, Critical: sig.Version == 6, Data: to})
	}
	h, err := s.digest(sig)
	if err != nil {
		return nil, err
	}
	d := &dataDigest{sig: sig, hash: h, w: h}
	if typ == packet.SigText {
		d.w = &textWriter{w: h}
	}
	return d, nil
}

// sum ends the digest; literal is what version 5 signatures cover.
func (d *dataDigest) sum(literal []byte) ([]byte, error) {
	if err := trailer(d.hash, d.sig, literal); err != nil {
		return nil, err
	}
	return d.hash.Sum(nil), nil
}

func signatureType(o *SignOptions) packet.SignatureType {
	if o.Text {
		return packet.SigText
	}
	return packet.SigBinary
}

// literalHeader is the header of the literal data packet, which is also what
// version 5 signatures cover.
func literalHeader(o *SignOptions) ([]byte, error) {
	l := packet.Literal{Format: 'b', FileName: []byte(o.FileName)}
	if o.Text {
		l.Format = 'u'
	}
	if !o.ModTime.IsZero() {
		t := o.ModTime.Unix()
		if t < 0 || t > 1<<32-1 {
			return nil, malformed("call: the modification time cannot be written")
		}
		l.Date = uint32(t)
	}
	return l.AppendBody(nil)
}

// writeMessage writes src as a literal data packet, between the one-pass
// packets and the signatures of the signers (RFC 9580 10.3).
func writeMessage(w io.Writer, src io.Reader, signers []*signing, o *SignOptions) error {
	header, err := literalHeader(o)
	if err != nil {
		return err
	}
	var digests []*dataDigest
	for _, s := range signers {
		d, err := newDataDigest(s, o, signatureType(o))
		if err != nil {
			return err
		}
		digests = append(digests, d)
	}
	for i, s := range signers {
		sig := digests[i].sig
		ops := &packet.OnePassSignature{Version: 3, Type: sig.Type, Hash: sig.Hash, Algorithm: sig.Algorithm, KeyID: s.key.KeyID()}
		if sig.Version == 6 {
			ops.Version, ops.Salt, ops.Fingerprint = 6, sig.Salt, s.key.Fingerprint()
		}
		if i == len(signers)-1 {
			ops.Nested = 1
		}
		if err := writePacket(w, ops); err != nil {
			return err
		}
	}
	literal := newPartialWriter(w, packet.TagLiteralData)
	if _, err := literal.Write(header); err != nil {
		return err
	}
	writers := []io.Writer{literal}
	for _, d := range digests {
		writers = append(writers, d.w)
	}
	var content io.Writer = io.MultiWriter(writers...)
	if o.Text {
		// Text is stored with CR LF line ends (RFC 9580 5.9).
		content = &textWriter{w: content}
	}
	if _, err := io.Copy(content, src); err != nil {
		return err
	}
	if err := literal.Close(); err != nil {
		return err
	}
	for i := len(signers) - 1; i >= 0; i-- {
		d := digests[i]
		digest, err := d.sum(header)
		if err != nil {
			return err
		}
		if err := signers[i].sign(o, d.sig, d.hash, digest); err != nil {
			return err
		}
		if err := writePacket(w, d.sig); err != nil {
			return err
		}
	}
	return nil
}

// detachedDigests reads src into the digests of the signers.
func detachedDigests(src io.Reader, signers []*signing, o *SignOptions) ([]*dataDigest, error) {
	var digests []*dataDigest
	var writers []io.Writer
	for _, s := range signers {
		d, err := newDataDigest(s, o, signatureType(o))
		if err != nil {
			return nil, err
		}
		digests, writers = append(digests, d), append(writers, d.w)
	}
	_, err := io.Copy(io.MultiWriter(writers...), src)
	return digests, err
}

// SignDetached writes signatures of src, without src, to dst.
func SignDetached(dst io.Writer, src io.Reader, signers []Signer, opts *SignOptions) error {
	o := signOptions(opts)
	list, err := resolveSigners(signers, &o, true)
	if err != nil {
		return err
	}
	digests, err := detachedDigests(src, list, &o)
	if err != nil {
		return err
	}
	var out []byte
	for i, d := range digests {
		digest, err := d.sum(nil)
		if err != nil {
			return err
		}
		if err := list[i].sign(&o, d.sig, d.hash, digest); err != nil {
			return err
		}
		if out, err = packet.AppendPacket(out, d.sig); err != nil {
			return err
		}
	}
	return armored(dst, o.Armor, packet.ArmorSignature, anyLegacy(list), func(w io.Writer) error {
		_, err := w.Write(out)
		return err
	})
}

// SignCleartext writes a cleartext signed message (RFC 9580 7). The signatures
// are of text: white space at line ends and the final line break are not
// covered by them.
func SignCleartext(dst io.Writer, src io.Reader, signers []Signer, opts *SignOptions) error {
	o := signOptions(opts)
	o.Text = true
	list, err := resolveSigners(signers, &o, true)
	if err != nil {
		return err
	}
	var digests []*dataDigest
	var names []string
	for _, s := range list {
		d, err := newDataDigest(s, &o, packet.SigText)
		if err != nil {
			return err
		}
		digests = append(digests, d)
		// The header is for the signature versions before 6 (RFC 9580 7.1).
		if d.sig.Version != 6 {
			info, _ := hashFor(s.id)
			if name := strings.Replace(string(info.name), "SHA-", "SHA", 1); !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	w := bufio.NewWriter(dst)
	w.WriteString(clearHeader + "\n")
	if len(names) > 0 {
		w.WriteString("Hash: " + strings.Join(names, ",") + "\n")
	}
	w.WriteString("\n")
	writers := make([]io.Writer, len(digests))
	for i, d := range digests {
		writers[i] = d.w
	}
	if err := writeCleartext(w, src, io.MultiWriter(writers...)); err != nil {
		return err
	}
	var packets []byte
	for i, d := range digests {
		digest, err := d.sum([]byte{'t', 0, 0, 0, 0, 0})
		if err != nil {
			return err
		}
		if err := list[i].sign(&o, d.sig, d.hash, digest); err != nil {
			return err
		}
		if packets, err = packet.AppendPacket(packets, d.sig); err != nil {
			return err
		}
	}
	if err := armored(w, true, packet.ArmorSignature, anyLegacy(list), func(a io.Writer) error {
		_, err := a.Write(packets)
		return err
	}); err != nil {
		return err
	}
	return w.Flush()
}

// writeCleartext writes the dash-escaped text of src to w, and to digest what
// the signatures cover: the lines without white space at their ends, joined by
// line breaks, without a final one.
func writeCleartext(w *bufio.Writer, src io.Reader, digest io.Writer) error {
	br := bufio.NewReader(src)
	var space []byte // white space that ends the line unless more follows
	start, first := true, true
	for {
		part, err := br.ReadSlice('\n')
		if len(part) > 0 {
			if start {
				if !first {
					digest.Write([]byte{'\n'})
				}
				// RFC 9580 7.2; "From " for mail transports.
				peek := part
				if part[0] == '-' || part[0] == 'F' && len(peek) >= 5 && string(peek[:5]) == "From " {
					w.WriteString("- ")
				}
				start, first = false, false
			}
			w.Write(part)
			text, ended := bytes.CutSuffix(part, []byte{'\n'})
			kept := bytes.TrimRight(text, " \t\r")
			if len(kept) > 0 {
				digest.Write(space)
				digest.Write(kept)
				space = space[:0]
			}
			space = append(space, text[len(kept):]...)
			if len(space) > maxCleartextSpace {
				return limited("white space run")
			}
			if ended {
				space, start = space[:0], true
			}
		}
		switch err {
		case nil, bufio.ErrBufferFull:
		case io.EOF:
			if !start || first {
				w.WriteByte('\n')
			}
			return nil
		default:
			return err
		}
	}
}

// maxCleartextSpace bounds the white space held until the line shows whether
// it ends there.
const maxCleartextSpace = 1 << 20
