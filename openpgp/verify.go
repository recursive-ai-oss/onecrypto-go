package openpgp

import (
	"bytes"
	"compress/bzip2"
	"compress/flate"
	"compress/zlib"
	"encoding"
	"errors"
	"hash"
	"io"
	"math"
	"slices"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/stdpolicy"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

// pending is a signature of data being digested. A one-pass packet announces
// it before the data; its signature packet then follows.
type pending struct {
	onePass *packet.OnePassSignature
	sig     *packet.Signature
	level   int
	digest  *digest // nil when none was started
	hashErr error
}

// digest is the hash of the signed data, as far as signatures share it: the
// algorithm, the version 6 salt and the text form. What follows the data
// differs for each signature and goes into a copy.
type digest struct {
	h    hash.Hash
	text *textWriter
}

func (d *digest) Write(b []byte) (int, error) {
	if d.text != nil {
		return d.text.Write(b)
	}
	return d.h.Write(b)
}

// copyOf returns a hash in the state of d. A hash that cannot be copied is
// never shared and is returned itself.
func (d *digest) copyOf(a packet.HashAlgorithm) (hash.Hash, error) {
	m, ok := d.h.(encoding.BinaryMarshaler)
	if !ok {
		return d.h, nil
	}
	state, err := m.MarshalBinary()
	if err != nil {
		return nil, err
	}
	info, _ := hashFor(a)
	h := info.new()
	u, ok := h.(encoding.BinaryUnmarshaler)
	if !ok {
		return nil, unsupported("this digest algorithm")
	}
	return h, u.UnmarshalBinary(state)
}

// The most hashes one content goes through: maxSaltedDigests for version 6
// signatures, whose salts give each a hash of its own, and maxDigests for the
// others, which share by algorithm and text form. They are counted apart, so
// that neither kind crowds out the other.
const (
	maxDigests       = 8
	maxSaltedDigests = 16
)

type digestKey struct {
	hash packet.HashAlgorithm
	salt string
	text bool
}

// digests are the hashes one content has to go through.
type digests struct {
	shared        map[digestKey]*digest
	writers       []io.Writer
	plain, salted int // how many of the writers are of each kind
}

// start gives p the digest of what is known of it ahead of the data. A
// signature that gets none is not checked, and p says why.
func (v *verifier) start(ds *digests, p *pending) {
	var s packet.Signature
	if p.sig != nil {
		s = *p.sig
		// A version 6 salt makes a hash of its own: none is spent on a key
		// that was not given.
		if k, err := v.candidates(p.sig); s.Version == 6 && err == nil && len(k) == 0 {
			return
		}
	} else {
		o := p.onePass
		s.Version, s.Type, s.Hash, s.Salt = o.Version, o.Type, o.Hash, o.Salt
		if o.Version == 6 && !v.hasKey(o.Fingerprint) {
			return
		}
	}
	key := digestKey{hash: s.Hash, text: s.Type == packet.SigText}
	if s.Version == 6 {
		key.salt = string(s.Salt)
	}
	h, err := newDigest(&s)
	if err != nil {
		p.hashErr = err
		return
	}
	if p.digest = ds.shared[key]; p.digest != nil {
		return
	}
	count, most := &ds.plain, maxDigests
	if s.Version == 6 {
		count, most = &ds.salted, maxSaltedDigests
	}
	if *count >= most {
		p.hashErr = limited("signature digest count")
		return
	}
	*count++
	p.digest = &digest{h: h}
	if key.text {
		p.digest.text = &textWriter{w: h}
	}
	ds.writers = append(ds.writers, p.digest)
	if _, ok := h.(encoding.BinaryMarshaler); ok {
		if ds.shared == nil {
			ds.shared = map[digestKey]*digest{}
		}
		ds.shared[key] = p.digest
	}
}

// hasKey reports whether a given certificate has the key with the
// fingerprint.
func (v *verifier) hasKey(fingerprint []byte) bool {
	return slices.ContainsFunc(v.opts.Signers, func(c *Certificate) bool {
		return slices.ContainsFunc(c.Keys(), func(k *Key) bool { return bytes.Equal(k.Fingerprint(), fingerprint) })
	})
}

// textWriter writes text in the canonical form, every line ending in CR LF
// (RFC 9580 5.2.1.2).
type textWriter struct {
	w  io.Writer
	cr bool // the last octet was a CR
}

func (t *textWriter) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			t.w.Write(p)
			t.cr = p[len(p)-1] == '\r'
			break
		}
		t.w.Write(p[:i])
		if i > 0 {
			t.cr = p[i-1] == '\r'
		}
		if !t.cr {
			t.w.Write([]byte{'\r'})
		}
		t.w.Write([]byte{'\n'})
		t.cr = false
		p = p[i+1:]
	}
	return n, nil
}

// verifier holds what one call needs.
type verifier struct {
	opts    VerifyOptions
	limits  policy.Limits
	now     time.Time
	packets int // read so far
	// encryptedTo are the primary key fingerprints of the certificates the
	// content is known to have been encrypted to.
	encryptedTo [][]byte
	// compressed counts the input of the outermost compressed packet.
	compressed *countedReader
	// joined are the certificates of which several copies were given, as one.
	joined map[string]*Certificate
}

func newVerifier(opts *VerifyOptions) *verifier {
	v := &verifier{}
	if opts != nil {
		v.opts = *opts
	}
	if v.opts.Policy == nil {
		v.opts.Policy = stdpolicy.Get()
	}
	v.limits = v.opts.Policy.Limits.WithDefaults()
	if len(v.opts.EncryptedTo) > 0 {
		v.encryptedTo = [][]byte{v.opts.EncryptedTo}
	}
	if v.now = v.opts.Time; v.now.IsZero() {
		v.now = time.Now()
	}
	return v
}

// packetSource is a *packet.Reader, or one with a packet put back.
type packetSource interface {
	Next() (*packet.Header, io.Reader, error)
}

type putBack struct {
	h    *packet.Header
	body io.Reader
	rest packetSource
}

func (p *putBack) Next() (*packet.Header, io.Reader, error) {
	if h := p.h; h != nil {
		p.h = nil
		return h, p.body, nil
	}
	return p.rest.Next()
}

// next returns the next packet that carries meaning, skipping markers,
// padding, trust and unknown non-critical packets (RFC 9580 4.3, 10.3).
func (v *verifier) next(r packetSource, skipped *int) (*packet.Header, io.Reader, error) {
	for {
		h, body, err := r.Next()
		if err != nil {
			return nil, nil, err
		}
		if v.packets++; v.packets > v.limits.MaxPackets {
			return nil, nil, limited("packet count")
		}
		switch {
		case h.Tag == packet.TagMarker || h.Tag == packet.TagPadding || h.Tag == packet.TagTrust || !h.Tag.Critical():
		default:
			return h, body, nil
		}
		if *skipped++; *skipped > v.limits.MaxAttributes {
			return nil, nil, limited("ignored packet count")
		}
	}
}

// small reads a whole packet that is not message content.
func (v *verifier) small(tag packet.Tag, body io.Reader, budget *int) (packet.Packet, error) {
	b, err := io.ReadAll(io.LimitReader(body, min(int64(*budget), math.MaxInt64-1)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > *budget {
		return nil, limited("message overhead")
	}
	*budget -= len(b)
	return packet.Decode(tag, b, v.limits)
}

// signaturePacket returns the signature of a signature packet. One of an
// unknown version comes back with only its version set.
func signaturePacket(p packet.Packet) *packet.Signature {
	switch s := p.(type) {
	case *packet.Signature:
		return s
	case *packet.Unknown:
		if len(s.Body) > 0 {
			return &packet.Signature{Version: s.Body[0]}
		}
	}
	return &packet.Signature{}
}

func knownVersion(v uint8) bool { return v >= 3 && v <= 6 }

// Verify verifies an inline signed message, binary or armored, possibly
// compressed, and writes its content to dst.
//
// The content is streamed to dst before its signatures can be checked: if
// Verify returns an error, what was written must be thrown away. A truncated
// message is an error.
//
// The error is nil when at least one signature is valid and none is invalid
// (every one valid with VerifyOptions.AllSignatures). With several signers the
// call therefore succeeds if one signature holds: a caller who needs all of them
// looks at each one in the result, or sets AllSignatures. The result is returned
// with the error whenever the message itself could be read.
//
// Each version 6 signature needs a pass of its own hash over the content, and
// at most 16 of them are checked, the first in the message whose key is given
// (a one-pass signature is taken in the order of the one-pass packets). Each
// further one of a given key is StatusRejected with an error matching
// onecrypto.ErrLimit. It was not checked: nothing is known of it, and a nil
// error does not say that it is sound. With AllSignatures it fails the call. A
// signature of a key that was not given is StatusNoKey and does not count
// towards the 16. Signatures of earlier versions share hashes and are held to
// 8 different ones in the same way. This holds for every verification.
func Verify(dst io.Writer, msg io.Reader, opts *VerifyOptions) (*Result, error) {
	v := newVerifier(opts)
	in, err := binaryInput(msg)
	if err != nil {
		return nil, err
	}
	return v.inline(dst, packet.NewReader(in))
}

// VerifyBytes is Verify for a message in memory. It returns content only with
// a nil error. It holds at most the MaxContentSize of the policy, and fails
// with an error matching onecrypto.ErrLimit on a longer content.
func VerifyBytes(msg []byte, opts *VerifyOptions) ([]byte, *Result, error) {
	content := held{max: newVerifier(opts).limits.MaxContentSize}
	r, err := Verify(&content, bytes.NewReader(msg), opts)
	if err != nil {
		return nil, r, err
	}
	return content.b.Bytes(), r, nil
}

// held collects the content of a one-call form up to a bound. Compression
// lets a short message hold far more than its own length.
type held struct {
	b   bytes.Buffer // not embedded, so that nothing fills it around Write
	max int64
}

func (h *held) Write(p []byte) (int, error) {
	if int64(len(p)) > h.max-int64(h.b.Len()) {
		return 0, limited("content size")
	}
	return h.b.Write(p)
}

func (v *verifier) inline(dst io.Writer, r *packet.Reader) (*Result, error) {
	m, err := v.message(dst, r, true, true)
	if err != nil {
		return nil, err
	}
	return m.result, v.conclude(m.result, m.signatures, m.meta)
}

// message is a parsed message whose signatures are still to be judged.
type message struct {
	result     *Result
	signatures []*pending
	// meta is the literal data header that version 5 signatures cover.
	meta []byte
}

// message reads one signed, compressed or literal message and writes its
// content to dst. requireSigned refuses literal data without a signature;
// digest asks for the digests that judging the signatures needs.
func (v *verifier) message(dst io.Writer, r packetSource, requireSigned, digest bool) (*message, error) {
	grammar := malformed("message")
	levels := []packetSource{r}
	var list []*pending
	budget := v.limits.MaxMessageOverhead
	skipped := 0
	result := &Result{}
	var literal *packet.Literal
	var content io.Reader
	for literal == nil {
		h, body, err := v.next(levels[len(levels)-1], &skipped)
		if err != nil {
			if err == io.EOF {
				return nil, grammar
			}
			return nil, err
		}
		switch h.Tag {
		case packet.TagOnePassSignature, packet.TagSignature:
			p, err := v.small(h.Tag, body, &budget)
			if err != nil {
				return nil, err
			}
			if len(list) >= v.limits.MaxSigners {
				return nil, limited("signature count")
			}
			pd := &pending{level: len(levels) - 1}
			if h.Tag == packet.TagSignature {
				pd.sig = signaturePacket(p)
			} else if o, ok := p.(*packet.OnePassSignature); ok {
				pd.onePass = o
			} else {
				pd.onePass = &packet.OnePassSignature{} // unknown version
			}
			list = append(list, pd)
		case packet.TagCompressedData:
			// A message may nest, but not without bound.
			if len(levels) > min(maxNesting, v.limits.MaxDepth) {
				return nil, limited("compression depth")
			}
			d, err := v.decompress(body)
			if err != nil {
				return nil, err
			}
			levels = append(levels, packet.NewReader(d))
		case packet.TagLiteralData:
			if len(list) == 0 && requireSigned {
				return nil, ErrNoSignatures
			}
			if literal, err = packet.ReadLiteralHeader(body); err != nil {
				return nil, err
			}
			content = body
		case packet.TagPublicKeySessionKey, packet.TagSymmetricKeySessionKey, packet.TagIntegrityProtected,
			packet.TagSymmetricallyEncrypted, packet.TagAEADEncrypted:
			return nil, malformed("signed message: it is encrypted, use Decrypt")
		default:
			return nil, grammar
		}
	}
	result.Format, result.FileName = literal.Format, string(literal.FileName)
	if literal.Date != 0 {
		result.ModTime = time.Unix(int64(literal.Date), 0).UTC()
	}
	var ds digests
	for _, p := range list {
		if digest {
			v.start(&ds, p)
		}
	}
	if _, err := io.Copy(io.MultiWriter(append([]io.Writer{dst}, ds.writers...)...), content); err != nil {
		return nil, err
	}
	// Unwind: at each level, the signatures that match its one-pass packets,
	// innermost first, and then nothing.
	var trailing []*pending
	for level := len(levels) - 1; level >= 0; level-- {
		for i := len(list) - 1; i >= 0; i-- {
			p := list[i]
			if p.level != level || p.onePass == nil {
				continue
			}
			h, body, err := v.next(levels[level], &skipped)
			if err != nil {
				if err == io.EOF {
					return nil, malformed("message: a one-pass signature is not closed")
				}
				return nil, err
			}
			if h.Tag != packet.TagSignature {
				return nil, grammar
			}
			packetBody, err := v.small(h.Tag, body, &budget)
			if err != nil {
				return nil, err
			}
			s, o := signaturePacket(packetBody), p.onePass
			if knownVersion(s.Version) && (o.Version == 3 || o.Version == 6) &&
				(s.Type != o.Type || s.Hash != o.Hash || s.Algorithm != o.Algorithm ||
					(o.Version == 6) != (s.Version == 6) || !bytes.Equal(s.Salt, o.Salt) && o.Version == 6) {
				return nil, malformed("message: a signature does not match its one-pass packet")
			}
			p.sig = s
			trailing = append(trailing, p)
		}
		if _, _, err := v.next(levels[level], &skipped); err != io.EOF {
			if err == nil {
				return nil, malformed("message: data after the signed message")
			}
			return nil, err
		}
	}
	var ordered []*pending
	for _, p := range list {
		if p.onePass == nil {
			ordered = append(ordered, p)
		}
	}
	ordered = append(ordered, trailing...)
	var meta []byte
	meta = append(append(meta, literal.Format, byte(len(literal.FileName))), literal.FileName...)
	d := literal.Date
	meta = append(meta, byte(d>>24), byte(d>>16), byte(d>>8), byte(d))
	return &message{result: result, signatures: ordered, meta: meta}, nil
}

// VerifyDetached verifies the signatures, binary or armored, over content.
// The error is as for Verify. Nothing of the content is kept in memory.
//
// signature holds signatures and nothing else: binary signature packets, or
// one or more PGP SIGNATURE armored blocks, all of which are read, their
// signatures counting as one list against the MaxSigners limit. Plain text
// before, between and after the blocks is ignored; text before the first block
// must begin with an ASCII character, or the file is taken for binary. A block
// that cannot be read fails the call. Public key blocks after a signature are
// passed over: their keys are not trusted, and Result.IgnoredKeyBlocks counts
// them. A block with that label that holds anything but keys, a block of any
// other kind, wherever it stands, and a cleartext signed message, whose text
// would not be what is verified, give an error matching onecrypto.ErrFormat.
func VerifyDetached(signature, content io.Reader, opts *VerifyOptions) (*Result, error) {
	v := newVerifier(opts)
	list, keys, err := v.detachedSignatures(signature)
	if err != nil {
		return nil, err
	}
	var ds digests
	for _, p := range list {
		v.start(&ds, p)
	}
	if _, err := io.Copy(io.MultiWriter(ds.writers...), content); err != nil {
		return nil, err
	}
	result := &Result{IgnoredKeyBlocks: keys}
	return result, v.conclude(result, list, nil)
}

// signatureSet gathers the signatures of one or more packet sequences, which
// share their limits.
type signatureSet struct {
	list            []*pending
	budget, skipped int
}

// signatures reads a sequence of nothing but signature packets.
func (v *verifier) signatures(in io.Reader) ([]*pending, error) {
	set := signatureSet{budget: v.limits.MaxMessageOverhead}
	if err := v.addSignatures(&set, in); err != nil {
		return nil, err
	}
	if len(set.list) == 0 {
		return nil, ErrNoSignatures
	}
	return set.list, nil
}

// addSignatures adds to set the signature packets of in.
func (v *verifier) addSignatures(set *signatureSet, in io.Reader) error {
	r := packet.NewReader(in)
	for {
		h, body, err := v.next(r, &set.skipped)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if h.Tag != packet.TagSignature {
			return malformed("signature: another packet among the signatures")
		}
		p, err := v.small(h.Tag, body, &set.budget)
		if err != nil {
			return err
		}
		if len(set.list) >= v.limits.MaxSigners {
			return limited("signature count")
		}
		set.list = append(set.list, &pending{sig: signaturePacket(p)})
	}
}

type boundedReader struct {
	r    io.Reader
	left int64
	// With a ratio above zero, the output is also held to that many octets for
	// each one that source has given.
	ratio, out int64
	source     *countedReader
}

type countedReader struct {
	r io.Reader
	n int64
}

func (c *countedReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func (b *boundedReader) Read(p []byte) (int, error) {
	if int64(len(p))-1 > b.left {
		p = p[:b.left+1]
	}
	n, err := b.r.Read(p)
	if int64(n) > b.left {
		return 0, limited("decompressed size")
	}
	b.left -= int64(n)
	if b.out += int64(n); b.ratio > 0 && b.out/b.ratio > b.source.n {
		return 0, limited("decompression ratio")
	}
	return n, err
}

// decompressed reports the errors of a decompressor as malformed data.
type decompressed struct{ r io.Reader }

func (d decompressed) Read(p []byte) (int, error) {
	n, err := d.r.Read(p)
	if err != nil && err != io.EOF && !errors.Is(err, errs.ErrFormat) && !errors.Is(err, errs.ErrLimit) {
		err = errs.Wrap(errs.ErrFormat, "openpgp: malformed compressed data", err)
	}
	return n, err
}

// decompress reads the body of a compressed data packet (RFC 9580 5.6).
func (v *verifier) decompress(body io.Reader) (io.Reader, error) {
	var a [1]byte
	if _, err := io.ReadFull(body, a[:]); err != nil {
		return nil, malformed("compressed data")
	}
	// Nested layers are measured against what the message itself spent.
	if v.compressed == nil {
		v.compressed = &countedReader{r: body}
		body = v.compressed
	}
	var r io.Reader
	switch packet.CompressionAlgorithm(a[0]) {
	case packet.Uncompressed:
		r = body
	case packet.ZIP:
		r = flate.NewReader(body)
	case packet.ZLIB:
		z, err := zlib.NewReader(body)
		if err != nil {
			return nil, errs.Wrap(errs.ErrFormat, "openpgp: malformed compressed data", err)
		}
		r = z
	case packet.BZip2:
		r = bzip2.NewReader(body)
	default:
		return nil, unsupported("this compression algorithm")
	}
	// The packets inside are bounded too, whatever their kind.
	return &boundedReader{r: decompressed{r}, left: v.limits.MaxDecompressedSize,
		ratio: int64(v.limits.MaxDecompressionRatio), source: v.compressed}, nil
}

// conclude judges every signature and decides the error of the call.
func (v *verifier) conclude(result *Result, list []*pending, literal []byte) error {
	if len(list) == 0 {
		return ErrNoSignatures
	}
	tried := 0
	for _, p := range list {
		result.Signatures = append(result.Signatures, v.judge(p, literal, &tried))
	}
	var valid, failed *Signature
	for _, s := range result.Signatures {
		switch {
		case s.Status == StatusValid:
			valid = s
		case failed == nil || s.Status == StatusInvalid && failed.Status != StatusInvalid:
			failed = s
		}
	}
	if failed != nil && (valid == nil || v.opts.AllSignatures || failed.Status == StatusInvalid) {
		return failed.Err
	}
	return nil
}

// candidates returns the given keys that a signature names, or all of them
// when it names none.
func (v *verifier) candidates(s *packet.Signature) ([]*Key, error) {
	fps, ids := s.Issuers()
	all := append(slices.Clip(fps), ids...)
	named := func(k *Key) bool {
		if len(all) == 0 {
			return k.Public.Algorithm == s.Algorithm
		}
		return slices.ContainsFunc(all, func(id []byte) bool { return matches(k, id) })
	}
	var out []*Key
	for _, c := range v.opts.Signers {
		if !slices.ContainsFunc(c.Keys(), named) ||
			slices.ContainsFunc(out, func(k *Key) bool { return bytes.Equal(k.cert.Primary.fingerprint, c.Primary.fingerprint) }) {
			continue
		}
		// A key is taken from whichever copy has it and judged by all of them,
		// those among the revokers included.
		full, err := v.together(c)
		if err != nil {
			return nil, err
		}
		for _, k := range full.Keys() {
			if len(out) >= maxKeyTries {
				return out, nil
			}
			if named(k) {
				out = append(out, k)
			}
		}
	}
	return out, nil
}

// together is together over the certificates given, made once for each.
func (v *verifier) together(c *Certificate) (*Certificate, error) {
	if full := v.joined[string(c.Primary.fingerprint)]; full != nil {
		return full, nil
	}
	full, err := together(c, v.opts.Signers, v.opts.Revokers)
	if err != nil || full == c {
		return full, err
	}
	if v.joined == nil {
		v.joined = map[string]*Certificate{}
	}
	v.joined[string(c.Primary.fingerprint)] = full
	return full, nil
}

// intended reports whether the signature names its intended recipients (RFC
// 9580 5.2.3.36), and whether one the content was encrypted to is among them.
func (v *verifier) intended(s *packet.Signature) (named, listed bool) {
	for _, p := range s.Hashed {
		if p.Type != packet.SubIntendedRecipient {
			continue
		}
		named = true
		// A key version octet, then the primary key fingerprint.
		for _, to := range v.encryptedTo {
			if len(p.Data) == 1+len(to) && bytes.Equal(p.Data[1:], to) {
				return true, true
			}
		}
	}
	return named, false
}

// maxNesting is the most compressed packets one inside another.
const maxNesting = 4

// maxKeyTries bounds the signature verifications of one message.
const maxKeyTries = 256

// judge decides the status of one signature.
func (v *verifier) judge(p *pending, literal []byte, tried *int) *Signature {
	s := p.sig
	out := &Signature{Packet: s}
	set := func(status Status, category error, reason string) *Signature {
		out.Status = status
		out.Err = &SignatureError{Status: status, Reason: reason, Err: category}
		return out
	}
	fail := func(err error) *Signature {
		status := StatusInvalid
		switch {
		case errors.Is(err, errs.ErrUnsupported):
			status = StatusUnsupported
		case errors.Is(err, errs.ErrPolicy):
			status = StatusRejected
		}
		return set(status, err, err.Error())
	}
	if !knownVersion(s.Version) {
		return set(StatusUnsupported, errs.ErrUnsupported, "unknown signature version")
	}
	created, hasTime := s.CreationTime()
	if hasTime {
		out.Created = time.Unix(int64(created), 0).UTC()
	}
	// Only signatures of data say anything about data.
	if s.Type != packet.SigBinary && s.Type != packet.SigText {
		return set(StatusInvalid, errs.ErrTampered, "not a signature of data")
	}
	candidates, err := v.candidates(s)
	if err != nil {
		return fail(err)
	}
	if len(candidates) == 0 {
		return set(StatusNoKey, errs.ErrWrongKey, "no certificate given has the signing key")
	}
	decision, err := judgeDigest(s, v.opts.Policy, v.now)
	if err != nil {
		return fail(err)
	}
	if p.digest == nil {
		if p.hashErr == nil {
			return set(StatusInvalid, errs.ErrTampered, "the one-pass packet names another key")
		}
		// Over the bound on hashes: this signature alone is set aside, not
		// checked and so neither valid nor invalid.
		if errors.Is(p.hashErr, errs.ErrLimit) {
			return set(StatusRejected, p.hashErr, p.hashErr.Error())
		}
		return fail(p.hashErr)
	}
	h, err := p.digest.copyOf(s.Hash)
	if err != nil {
		return fail(err)
	}
	if err := trailer(h, s, literal); err != nil {
		return fail(err)
	}
	digest := h.Sum(nil)
	var key *Key
	var checkErr error
	for _, k := range candidates {
		if !versionsMatch(k.Public.Version, s.Version) {
			checkErr = errs.New(errs.ErrTampered, "openpgp: signature and key versions differ")
			continue
		}
		if *tried >= maxKeyTries {
			return fail(limited("signature verification count"))
		}
		*tried++
		if checkErr = checkPrefix(k.Public, s, digest, v.opts.Policy, v.now); checkErr == nil {
			key = k
			break
		}
	}
	if key == nil {
		return fail(checkErr)
	}
	out.Key, out.Signer = key, key.cert
	switch {
	case !knownCritical(s):
		return set(StatusRejected, errs.ErrUnsupported, "an unknown critical subpacket")
	case !hasTime:
		return set(StatusInvalid, errs.ErrFormat, "no creation time")
	case out.Created.After(v.now):
		return set(StatusRejected, errs.ErrPolicy, "made in the future")
	case signatureExpired(s, v.now):
		return set(StatusRejected, errs.ErrPolicy, "the signature has expired")
	}
	switch named, listed := v.intended(s); {
	case named && len(v.encryptedTo) == 0:
		return set(StatusRejected, errs.ErrPolicy, "the signature is for named recipients, and it is not known that the content was encrypted to one of them")
	case named && !listed:
		return set(StatusRejected, errs.ErrPolicy, "the signature is for other recipients than the one the content was encrypted to")
	}
	j := key.cert.judge(out.Created, v.now, v.opts.Policy)
	j.revokers = append(slices.Clip(v.opts.Signers), v.opts.Revokers...)
	state := j.state(key)
	out.UncheckedRevocation = state.UncheckedRevocation
	if !state.Valid {
		category := errs.ErrPolicy
		if state.LimitReached {
			category = errs.Wrap(errs.ErrLimit, "openpgp: too many signatures to check", errs.ErrPolicy)
		}
		return set(StatusKeyNotValid, category, "signing key: "+state.Reason)
	}
	if state.Usage&UsageSign == 0 {
		return set(StatusKeyNotValid, errs.ErrPolicy, "the key may not sign")
	}
	if decision.Verdict == policy.Flagged {
		out.Warnings = append(out.Warnings, decision)
	}
	keyDecision := v.opts.Policy.Check(policy.DSA, policy.UseVerify, v.now)
	if pub, err := publicKey(key.Public); err == nil && key.Public.Algorithm != packet.DSA {
		keyDecision = checkKey(v.opts.Policy, pub, policy.UseVerify, v.now)
	}
	if keyDecision.Verdict == policy.Flagged {
		out.Warnings = append(out.Warnings, keyDecision)
	}
	out.Status = StatusValid
	return out
}
