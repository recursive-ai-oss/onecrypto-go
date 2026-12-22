package cms

import (
	"bytes"
	"crypto/aes"
	"io"
	"math"

	"recursiveai.org/go/onecrypto/ccm"
	"recursiveai.org/go/onecrypto/internal/errs"
)

// CCM puts the length of the message into its first block, so it cannot run
// over a stream: both directions hold the content, up to MaxContentSize.

// ccmNonceSize is the nonce written. It leaves four octets to count the
// length, and each content key is new, so nonces need no more room.
const ccmNonceSize = 11

// oneOver is what to read to tell whether a stream is longer than limit, which
// may be the largest there is.
func oneOver(limit int64) int64 {
	return min(limit, math.MaxInt64-1) + 1
}

// readAll reads content of at most limit octets.
func readAll(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, oneOver(limit)))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, limited("content size")
	}
	return data, nil
}

func (e *encryption) sealCCM(dst io.Writer, content io.Reader) ([]byte, error) {
	block, err := aes.NewCipher(e.key)
	if err != nil {
		return nil, err
	}
	aead, err := ccm.NewWithSizes(block, len(e.iv), 16)
	if err != nil {
		return nil, err
	}
	// The most a nonce of this size can count.
	data, err := readAll(content, min(e.limits.MaxContentSize, 1<<31-1))
	if err != nil {
		return nil, err
	}
	sealed := aead.Seal(data[:0], e.iv, data, e.authDER)
	n := len(sealed) - aead.Overhead()
	if _, err := dst.Write(sealed[:n]); err != nil {
		return nil, err
	}
	return bytes.Clone(sealed[n:]), nil
}

// openCCM writes nothing before the tag has been checked, whatever
// ReleaseUnverified says.
func (d *decryption) openCCM(w io.Writer, r *envelopeReader, c contentAlgorithm, cek []byte, good bool) error {
	block, err := aes.NewCipher(cek)
	if err != nil {
		return err
	}
	aead, err := ccm.NewWithSizes(block, len(c.iv), c.tagLen)
	if err != nil {
		return err
	}
	sealed, err := readAll(r.content, d.limits.MaxContentSize)
	if err != nil {
		return err
	}
	if err := r.finish(); err != nil {
		return err
	}
	if len(r.mac) != c.tagLen {
		return errs.ErrDecryption
	}
	sealed = append(sealed, r.mac...)
	// Open also refuses content longer than the nonce can count.
	plain, err := aead.Open(sealed[:0], c.iv, sealed, r.authDER)
	if err != nil || !good {
		return errs.ErrDecryption
	}
	if err := checkAuthenticated(r); err != nil {
		return err
	}
	_, err = w.Write(plain)
	return err
}
