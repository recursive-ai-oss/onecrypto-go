package pbe

import (
	"encoding/binary"
	"hash"
	"unicode/utf16"
	"unicode/utf8"

	"recursiveai.org/go/onecrypto/internal/errs"
)

// The purposes of the PKCS #12 derivation (RFC 7292 B.3).
const (
	P12Key byte = 1
	P12IV  byte = 2
	P12MAC byte = 3
)

// BMPString returns a UTF-8 password as the PKCS #12 derivation takes it:
// UTF-16 big endian with a terminating zero character (RFC 7292 B.1).
func BMPString(password []byte) ([]byte, error) {
	if !utf8.Valid(password) {
		return nil, errs.New(errs.ErrPassphrase, "onecrypto: passphrase is not valid UTF-8")
	}
	out := make([]byte, 0, 2*len(password)+2)
	for len(password) > 0 {
		r, n := utf8.DecodeRune(password)
		password = password[n:]
		if r > 0xffff {
			a, b := utf16.EncodeRune(r)
			out = binary.BigEndian.AppendUint16(out, uint16(a))
			r = b
		}
		out = binary.BigEndian.AppendUint16(out, uint16(r))
	}
	return append(out, 0, 0), nil
}

// BMPPasswords returns the encodings to try for a password. An empty password
// is found in files both as the terminator alone and as no bytes at all.
func BMPPasswords(password []byte) ([][]byte, error) {
	b, err := BMPString(password)
	if err != nil {
		return nil, err
	}
	if len(password) == 0 {
		return [][]byte{b, {}}, nil
	}
	return [][]byte{b}, nil
}

// P12Derive is the key derivation of RFC 7292 B.2. The caller has bounded the
// iteration count and the salt.
func P12Derive(newHash func() hash.Hash, bmp, salt []byte, id byte, iterations int64, n int) []byte {
	h := newHash()
	u, v := h.Size(), h.BlockSize()
	// fill repeats s to the next multiple of v.
	fill := func(s []byte) []byte {
		out := make([]byte, v*((len(s)+v-1)/v))
		for i := range out {
			out[i] = s[i%len(s)]
		}
		return out
	}
	d := make([]byte, v)
	for i := range d {
		d[i] = id
	}
	in := append(fill(salt), fill(bmp)...)
	out := make([]byte, 0, n+u)
	a := make([]byte, 0, u)
	b := make([]byte, v)
	for {
		h.Reset()
		h.Write(d)
		h.Write(in)
		a = h.Sum(a[:0])
		for i := int64(1); i < iterations; i++ {
			h.Reset()
			h.Write(a)
			a = h.Sum(a[:0])
		}
		out = append(out, a...)
		if len(out) >= n {
			break
		}
		for i := range b {
			b[i] = a[i%u]
		}
		// Each v-byte block of I becomes block + B + 1 mod 2^(8v).
		for j := 0; j < len(in); j += v {
			carry := uint(1)
			for i := v - 1; i >= 0; i-- {
				carry += uint(in[j+i]) + uint(b[i])
				in[j+i] = byte(carry)
				carry >>= 8
			}
		}
	}
	clear(in)
	clear(a)
	clear(b)
	clear(out[n:cap(out)])
	return out[:n]
}
