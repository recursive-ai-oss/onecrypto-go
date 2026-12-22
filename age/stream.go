package age

import (
	"bufio"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"io"

	"recursiveai.org/go/onecrypto/chacha20poly1305"
	"recursiveai.org/go/onecrypto/internal/errs"
)

const (
	chunkSize       = 64 << 10
	sealedSize      = chunkSize + chacha20poly1305.Overhead
	streamNonceSize = 16
)

// derive is HKDF-SHA-256 with a 32-byte output.
func derive(secret, salt []byte, info string) ([]byte, error) {
	key, err := hkdf.Key(sha256.New, secret, salt, info, 32)
	if err != nil {
		// GODEBUG=fips140=only refuses a secret under 112 bits, which the
		// empty one of the SSH tweak is.
		return nil, errs.Wrap(errs.ErrPolicy, "age: HKDF is not allowed", err)
	}
	return key, nil
}

func payloadAEAD(fileKey, nonce []byte) (cipher.AEAD, error) {
	key, err := derive(fileKey, nonce, "payload")
	if err != nil {
		return nil, err
	}
	defer clear(key)
	return chacha20poly1305.New(key)
}

// chunkNonce is the 11-byte big-endian counter and the flag of the final chunk.
func chunkNonce(counter uint64, final bool) []byte {
	n := make([]byte, chacha20poly1305.NonceSize)
	binary.BigEndian.PutUint64(n[3:11], counter)
	if final {
		n[11] = 1
	}
	return n
}

var errClosed = errs.New(errs.ErrFormat, "age: write after Close")

type writer struct {
	dst     io.Writer
	armor   *armorWriter
	aead    cipher.AEAD
	buf     []byte
	sealed  []byte
	counter uint64
	err     error
}

func (w *writer) flush(final bool) error {
	w.sealed = w.aead.Seal(w.sealed[:0], chunkNonce(w.counter, final), w.buf, nil)
	w.counter++
	w.buf = w.buf[:0]
	_, err := w.dst.Write(w.sealed)
	return err
}

// Write encrypts p. A full chunk is held back until more follows, because the
// last chunk is sealed differently.
func (w *writer) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	n := 0
	for len(p) > 0 {
		if len(w.buf) == chunkSize {
			if w.err = w.flush(false); w.err != nil {
				return n, w.err
			}
		}
		take := min(len(p), chunkSize-len(w.buf))
		w.buf = append(w.buf, p[:take]...)
		p, n = p[take:], n+take
	}
	return n, nil
}

// Close seals the final chunk.
func (w *writer) Close() error {
	if w.err != nil {
		if w.err == errClosed {
			return nil
		}
		return w.err
	}
	w.err = w.flush(true)
	if w.err == nil && w.armor != nil {
		w.err = w.armor.Close()
	}
	clear(w.buf[:cap(w.buf)])
	if w.err != nil {
		return w.err
	}
	w.err = errClosed
	return nil
}

type reader struct {
	src     *bufio.Reader
	aead    cipher.AEAD
	chunk   []byte
	out     []byte
	plain   []byte
	counter uint64
	err     error
}

// next reads and opens one chunk into r.plain. The error it returns applies
// after that plaintext; io.EOF means that the chunk was proven to be the last.
func (r *reader) next() error {
	if r.chunk == nil {
		r.chunk, r.out = make([]byte, sealedSize), make([]byte, 0, chunkSize)
	}
	n, err := io.ReadFull(r.src, r.chunk)
	last := false
	switch err {
	case nil:
		if _, err := r.src.Peek(1); err == io.EOF {
			last = true
		} else if err != nil {
			return err
		}
	case io.ErrUnexpectedEOF:
		last = true
	case io.EOF:
		return errPayload
	default:
		return err
	}
	in := r.chunk[:n]
	// Opening in place would destroy the chunk that may have to be opened a
	// second time.
	out := r.out
	plain, err := r.aead.Open(out, chunkNonce(r.counter, last), in, nil)
	final := last
	if err != nil {
		// A full chunk at the end that is not marked final means the file was
		// cut; one marked final with data behind it means data was appended.
		// Its content is authentic either way and is handed out before the
		// error.
		if n != sealedSize {
			return errPayload
		}
		final = !last
		if plain, err = r.aead.Open(out, chunkNonce(r.counter, final), in, nil); err != nil {
			return errPayload
		}
	}
	if final && len(plain) == 0 && r.counter != 0 {
		return errPayload
	}
	r.plain = plain
	r.counter++
	switch {
	case final != last:
		return errPayload
	case final:
		return io.EOF
	}
	return nil
}

func (r *reader) Read(p []byte) (int, error) {
	for len(r.plain) == 0 {
		if r.err != nil {
			return 0, r.err
		}
		r.err = r.next()
	}
	n := copy(p, r.plain)
	r.plain = r.plain[n:]
	return n, nil
}
