package cms

import (
	"crypto"
	"errors"
	"hash"
	"io"
	"slices"

	"recursiveai.org/go/onecrypto/der"
)

// hashSet hashes one stream with several algorithms.
type hashSet struct {
	kinds []crypto.Hash
	state []hash.Hash
}

func (s *hashSet) add(h crypto.Hash) {
	if !slices.Contains(s.kinds, h) {
		s.kinds = append(s.kinds, h)
		s.state = append(s.state, h.New())
	}
}

func (s *hashSet) writer() io.Writer {
	w := make([]io.Writer, len(s.state))
	for i, h := range s.state {
		w[i] = h
	}
	return io.MultiWriter(w...)
}

func (s *hashSet) sumInto(m map[crypto.Hash][]byte) {
	for i, h := range s.kinds {
		m[h] = s.state[i].Sum(nil)
	}
}

// signedReader walks a SignedData as a stream, buffering everything but the
// content.
type signedReader struct {
	r      *der.Reader
	budget int    // memory left for buffered elements
	what   string // the structure being read, "SignedData" when empty
}

func (s *signedReader) name() string {
	if s.what == "" {
		return "SignedData"
	}
	return s.what
}

// next reads the next header, treating the end of the level as malformed.
func (s *signedReader) next() (der.Header, error) {
	h, err := s.r.Next()
	if errors.Is(err, io.EOF) {
		err = malformed(s.name() + ": missing element")
	}
	return h, err
}

// enter reads a header that must be the given constructed element and goes
// into it.
func (s *signedReader) enter(class der.Class, tag uint32) error {
	h, err := s.next()
	if err != nil {
		return err
	}
	if !h.Is(class, tag) || !h.Constructed {
		return malformed(s.name())
	}
	return s.r.Enter()
}

// buffer reads the element whose header was just returned.
func (s *signedReader) buffer() (der.Element, error) {
	e, err := s.r.Element(s.budget)
	if err == nil {
		s.budget -= len(e.Raw)
	}
	return e, err
}

func (s *signedReader) element() (der.Element, error) {
	if _, err := s.next(); err != nil {
		return der.Element{}, err
	}
	return s.buffer()
}

// leave requires the current element to have nothing more in it.
func (s *signedReader) leave() error {
	_, err := s.r.Next()
	switch {
	case err == nil:
		return malformed(s.name() + ": unexpected element")
	case !errors.Is(err, io.EOF):
		return err
	}
	if s.r.Depth() == 0 {
		return nil
	}
	return s.r.Exit()
}

// Verify reads a SignedData that carries its content from msg, writes the
// content to dst as it goes past and then checks every signer. The content is
// not held in memory.
//
// What has been written to dst is UNVERIFIED until Verify returns a nil error.
// On any error, discard it. A nil dst discards the content.
//
// The error is nil only when the message has at least one signer, every
// signature is valid and, unless VerifyOptions.SignatureOnly is set, every
// signer chains to one of the roots. When the message could be read, the
// result is returned with the error and says which signer failed and how. A
// message without signers returns ErrNoSigners.
//
// Ed25519 without signed attributes cannot be verified in one pass; use
// [VerifyBytes] for such messages.
func Verify(dst io.Writer, msg io.Reader, opts *VerifyOptions) (*Result, error) {
	v := newVerifier(opts)
	if dst == nil {
		dst = io.Discard
	}
	l := v.limits
	s := &signedReader{r: der.NewReader(msg, derOptions(l)), budget: l.MaxMessageOverhead}
	sd := &SignedData{}

	// ContentInfo ::= SEQUENCE { contentType, [0] EXPLICIT SignedData }
	if err := s.enter(der.ClassUniversal, der.TagSequence); err != nil {
		return nil, err
	}
	t, err := s.element()
	if err != nil {
		return nil, err
	}
	if oid, err := t.OID(); err != nil || !t.IsUniversal(der.TagOID) || !oid.Equal(OIDSignedData) {
		return nil, malformed("message: not SignedData")
	}
	if err := s.enter(der.ClassContext, 0); err != nil {
		return nil, err
	}
	if err := s.enter(der.ClassUniversal, der.TagSequence); err != nil {
		return nil, err
	}
	e, err := s.element()
	if err != nil {
		return nil, err
	}
	if err := sd.setVersion(e); err != nil {
		return nil, err
	}
	if e, err = s.element(); err != nil {
		return nil, err
	}
	if err := sd.setDigestAlgorithms(e, l); err != nil {
		return nil, err
	}

	// EncapsulatedContentInfo
	if err := s.enter(der.ClassUniversal, der.TagSequence); err != nil {
		return nil, err
	}
	if e, err = s.element(); err != nil {
		return nil, err
	}
	if !e.IsUniversal(der.TagOID) {
		return nil, malformed("encapsulated content")
	}
	if sd.ContentType, err = e.OID(); err != nil {
		return nil, err
	}
	var hashes hashSet
	for _, a := range sd.DigestAlgorithms {
		if h, ok := digestHash(a); ok {
			hashes.add(h)
		}
	}
	attrs := &attrSetDetector{}
	h, err := s.r.Next()
	switch {
	case errors.Is(err, io.EOF):
		sd.Detached = true
	case err != nil:
		return nil, err
	default:
		if !h.Is(der.ClassContext, 0) || !h.Constructed {
			return nil, malformed("encapsulated content")
		}
		if err := s.r.Enter(); err != nil {
			return nil, err
		}
		if h, err = s.next(); err != nil {
			return nil, err
		}
		if !h.Is(der.ClassUniversal, der.TagOctetString) {
			return nil, unsupported("content that is not an OCTET STRING")
		}
		if _, err := io.Copy(io.MultiWriter(hashes.writer(), attrs, dst), s.r.OctetString()); err != nil {
			return nil, err
		}
		if err := s.leave(); err != nil { // [0]
			return nil, err
		}
	}
	if err := s.leave(); err != nil { // EncapsulatedContentInfo
		return nil, err
	}

	var trailer []der.Element
	for {
		_, err := s.r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if len(trailer) == 3 {
			return nil, malformed("SignedData")
		}
		if e, err = s.buffer(); err != nil {
			return nil, err
		}
		trailer = append(trailer, e)
	}
	if err := sd.setTrailer(trailer, l); err != nil {
		return nil, err
	}
	// SignedData, the explicit tag, ContentInfo, and nothing after it.
	for range 4 {
		if err := s.leave(); err != nil {
			return nil, err
		}
	}
	if sd.Detached && len(sd.Signers) > 0 {
		return nil, malformed("call: the content is detached, use VerifyDetached")
	}
	d := &digests{sums: map[crypto.Hash][]byte{}, attrs: attrs}
	hashes.sumInto(d.sums)
	return v.run(sd, d)
}
