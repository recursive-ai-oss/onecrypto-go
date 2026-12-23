package openpgp

// The writers of the three forms of encrypted data.

import (
	"crypto/cipher"
	"crypto/sha1"
	"hash"
	"io"
)

// chunkOctet is the chunk size octet of new data: 64 KiB.
const chunkOctet = 10

// aeadWriter seals chunks (RFC 9580 5.13.2). Close seals the last one and
// writes the final tag, without closing the underlying writer.
type aeadWriter struct {
	dst   io.Writer
	c     *chunking
	buf   []byte
	out   []byte
	index uint64
	total int64
	err   error
}

func (a *aeadWriter) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 && a.err == nil {
		m := min(len(p), a.c.size-len(a.buf))
		a.buf = append(a.buf, p[:m]...)
		p = p[m:]
		if len(a.buf) == a.c.size {
			a.seal()
		}
	}
	if a.err != nil {
		return 0, a.err
	}
	return n, nil
}

func (a *aeadWriter) seal() {
	nonce, ad := a.c.nonceAD(a.index, -1)
	a.out = a.c.aead.Seal(a.out[:0], nonce, a.buf, ad)
	a.index++
	a.total += int64(len(a.buf))
	a.buf = a.buf[:0]
	_, a.err = a.dst.Write(a.out)
}

func (a *aeadWriter) Close() error {
	if a.err == nil && len(a.buf) > 0 {
		a.seal()
	}
	if a.err == nil {
		nonce, ad := a.c.nonceAD(a.index, a.total)
		_, a.err = a.dst.Write(a.c.aead.Seal(nil, nonce, nil, ad))
	}
	return a.err
}

// mdcWriter encrypts version 1 integrity protected data and ends it with the
// Modification Detection Code (RFC 9580 5.13.1), which the format defines
// with SHA-1.
type mdcWriter struct {
	dst    io.Writer
	stream cipher.Stream
	hash   hash.Hash
	buf    []byte
}

// newMDCWriter writes the random prefix, whose last two octets repeat the two
// before them.
func newMDCWriter(dst io.Writer, block cipher.Block, random io.Reader) (*mdcWriter, error) {
	n := block.BlockSize()
	prefix := make([]byte, n+2)
	if _, err := io.ReadFull(random, prefix[:n]); err != nil {
		return nil, err
	}
	copy(prefix[n:], prefix[n-2:n])
	//lint:ignore SA1019 OpenPGP defines its data in CFB mode
	m := &mdcWriter{dst: dst, stream: cipher.NewCFBEncrypter(block, make([]byte, n)), hash: sha1.New()}
	_, err := m.Write(prefix)
	return m, err
}

func (m *mdcWriter) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		if len(m.buf) < min(len(p), mdcMaxBuffer) {
			m.buf = make([]byte, min(max(len(p), mdcMinBuffer), mdcMaxBuffer))
		}
		k := min(len(p), len(m.buf))
		m.hash.Write(p[:k])
		m.stream.XORKeyStream(m.buf[:k], p[:k])
		if _, err := m.dst.Write(m.buf[:k]); err != nil {
			return 0, err
		}
		p = p[k:]
	}
	return n, nil
}

func (m *mdcWriter) Close() error {
	m.hash.Write([]byte{0xd3, sha1.Size})
	trailer := m.hash.Sum([]byte{0xd3, sha1.Size})
	m.stream.XORKeyStream(trailer, trailer)
	_, err := m.dst.Write(trailer)
	return err
}
