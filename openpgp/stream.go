package openpgp

// The readers of the three forms of encrypted data. Each returns io.EOF only
// once everything has been authenticated, and errs.ErrDecryption for any
// failure to authenticate, truncation included.

import (
	"crypto/cipher"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"hash"
	"io"
	"slices"

	"recursiveai.org/go/onecrypto/internal/errs"
)

// sourceError turns what ends the ciphertext early into the one failure; an
// error of the caller's reader passes through.
func sourceError(err error) error {
	if err == io.ErrUnexpectedEOF || errors.Is(err, errs.ErrFormat) {
		return errs.ErrDecryption
	}
	return err
}

// fill appends to b from r until it holds want octets or r ends, growing the
// buffer only as data arrives.
func fill(r io.Reader, b []byte, want int) ([]byte, error) {
	for len(b) < want {
		if len(b) == cap(b) {
			b = slices.Grow(b, min(want-len(b), max(len(b), 4096)))
		}
		n, err := r.Read(b[len(b):min(cap(b), want)])
		b = b[:len(b)+n]
		if err != nil {
			return b, err
		}
	}
	return b, nil
}

// cfbReader decrypts a CFB stream, with no integrity of its own.
type cfbReader struct {
	src    io.Reader
	stream cipher.Stream
}

func (c *cfbReader) Read(p []byte) (int, error) {
	n, err := c.src.Read(p)
	c.stream.XORKeyStream(p[:n], p[:n])
	if err != nil && err != io.EOF {
		err = sourceError(err)
	}
	return n, err
}

// mdcTrailer is the size of the Modification Detection Code packet that ends
// version 1 data (RFC 9580 5.13.1).
const mdcTrailer = 2 + sha1.Size

// The buffers of version 1 data start small, so that a short message does not
// pay for the buffer of a long one.
const (
	mdcMinBuffer = 4 << 10
	mdcMaxBuffer = 32 << 10
)

// mdcReader returns the plaintext of version 1 data and checks its Modification
// Detection Code at the end.
type mdcReader struct {
	src        io.Reader
	hash       hash.Hash
	buf        []byte
	start, end int
	eof        bool
	err        error
}

// newMDCReader reads the random prefix, of one block and two octets. Its last
// two octets repeat the two before them, which is deliberately not checked:
// telling an attacker whether they do breaks the encryption.
func newMDCReader(src io.Reader, blockSize int) (*mdcReader, error) {
	m := &mdcReader{src: src, hash: sha1.New(), buf: make([]byte, mdcMinBuffer+mdcTrailer)}
	prefix := m.buf[:blockSize+2]
	if _, err := io.ReadFull(src, prefix); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return nil, sourceError(err)
	}
	m.hash.Write(prefix)
	return m, nil
}

func (m *mdcReader) Read(p []byte) (int, error) {
	for m.err == nil {
		if n := m.end - m.start - mdcTrailer; n > 0 {
			n = copy(p, m.buf[m.start:m.start+n])
			m.hash.Write(p[:n])
			m.start += n
			return n, nil
		}
		if m.eof {
			m.err = m.check()
			break
		}
		m.end = copy(m.buf, m.buf[m.start:m.end])
		m.start = 0
		n, err := m.src.Read(m.buf[m.end:])
		m.end += n
		if m.end == len(m.buf) && m.end < mdcMaxBuffer+mdcTrailer {
			m.buf = append(make([]byte, 0, mdcMaxBuffer+mdcTrailer), m.buf...)[:mdcMaxBuffer+mdcTrailer]
		}
		if err == io.EOF {
			m.eof = true
		} else if err != nil {
			m.err = sourceError(err)
		}
	}
	return 0, m.err
}

func (m *mdcReader) check() error {
	if m.end-m.start != mdcTrailer {
		return errs.ErrDecryption
	}
	// The header of the trailer is part of what is hashed.
	m.hash.Write([]byte{0xd3, 0x14})
	want := append([]byte{0xd3, 0x14}, m.hash.Sum(nil)...)
	if subtle.ConstantTimeCompare(want, m.buf[m.start:m.end]) != 1 {
		return errs.ErrDecryption
	}
	return io.EOF
}

// chunking is what distinguishes the two chunked AEAD formats.
type chunking struct {
	aead cipher.AEAD
	// iv is the whole nonce for LibrePGP, and what precedes the chunk index
	// for RFC 9580.
	iv []byte
	ad []byte
	// libre selects the OCB Encrypted Data packet of LibrePGP, whose index is
	// mixed into the IV and into the associated data.
	libre bool
	// size is the plaintext size of a chunk.
	size int
}

// dataChunking sets up RFC 9580 5.13.2: the key and nonce prefix are derived
// from the session key and the salt.
func dataChunking(h *dataHeader, key []byte) (*chunking, error) {
	c := &chunking{size: 1 << (h.chunk + 6)}
	if h.libre {
		a, err := newAEAD(h.aead, h.cipher, key)
		c.aead, c.iv, c.libre = a, h.iv, true
		c.ad = []byte{0xd4, 1, byte(h.cipher), byte(h.aead), h.chunk}
		return c, err
	}
	c.ad = []byte{0xd2, 2, byte(h.cipher), byte(h.aead), h.chunk}
	size := keySize(h.cipher)
	if len(key) != size || h.aead.NonceSize() == 0 {
		return nil, malformed("session key length")
	}
	okm, err := hkdfSHA256(key, h.salt, c.ad, size+h.aead.NonceSize()-8)
	if err != nil {
		return nil, err
	}
	defer clear(okm[:size])
	c.aead, err = newAEAD(h.aead, h.cipher, okm[:size])
	c.iv = okm[size:]
	return c, err
}

func hkdfSHA256(secret, salt, info []byte, n int) ([]byte, error) {
	return hkdfKey(sha256.New, secret, salt, info, n)
}

// nonceAD returns the nonce and associated data of chunk i, or of the final
// tag when total is not negative.
func (c *chunking) nonceAD(i uint64, total int64) (nonce, ad []byte) {
	ad = slices.Clone(c.ad)
	if c.libre {
		nonce = slices.Clone(c.iv)
		var x [8]byte
		binary.BigEndian.PutUint64(x[:], i)
		for j := range x {
			nonce[len(nonce)-8+j] ^= x[j]
		}
		ad = binary.BigEndian.AppendUint64(ad, i)
	} else {
		nonce = binary.BigEndian.AppendUint64(slices.Clone(c.iv), i)
	}
	if total >= 0 {
		ad = binary.BigEndian.AppendUint64(ad, uint64(total))
	}
	return nonce, ad
}

type aeadReader struct {
	src   io.Reader
	c     *chunking
	in    []byte // ciphertext read ahead
	plain []byte
	out   []byte // plain not yet returned
	index uint64
	total int64
	err   error
}

func (r *aeadReader) Read(p []byte) (int, error) {
	for len(r.out) == 0 && r.err == nil {
		r.err = r.next()
	}
	if len(r.out) == 0 {
		return 0, r.err
	}
	n := copy(p, r.out)
	r.out = r.out[n:]
	return n, nil
}

// next opens one chunk. A chunk is only known not to be the last when a whole
// chunk and both tags have been read.
func (r *aeadReader) next() error {
	full := r.c.size + tagSize
	var err error
	r.in, err = fill(r.src, r.in, full+tagSize)
	if err == nil {
		if err := r.open(r.in[:full]); err != nil {
			return err
		}
		r.in = r.in[:copy(r.in, r.in[full:])]
		return nil
	}
	if err != io.EOF {
		return sourceError(err)
	}
	n := len(r.in) - tagSize
	if n < 0 || n > 0 && n <= tagSize {
		return errs.ErrDecryption
	}
	if n > 0 {
		if err := r.open(r.in[:n]); err != nil {
			return err
		}
	}
	nonce, ad := r.c.nonceAD(r.index, r.total)
	if _, err := r.c.aead.Open(nil, nonce, r.in[n:], ad); err != nil {
		r.out = nil
		return errs.ErrDecryption
	}
	return io.EOF
}

func (r *aeadReader) open(chunk []byte) error {
	nonce, ad := r.c.nonceAD(r.index, -1)
	plain, err := r.c.aead.Open(r.plain[:0], nonce, chunk, ad)
	if err != nil {
		return errs.ErrDecryption
	}
	r.plain, r.out = plain, plain
	r.index++
	r.total += int64(len(plain))
	return nil
}
