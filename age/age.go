// Package age reads and writes files in the age v1 encryption format
// (c2sp.org/age).
//
// A file is encrypted to one or more recipients and opened with the identity
// that matches one of them:
//
//	id, err := age.GenerateIdentity()
//	// ...
//	sealed, err := age.EncryptBytes(data, []age.Recipient{id.Recipient()}, nil)
//	// ...
//	data, err = age.DecryptBytes(sealed, id)
//
// NewWriter and NewReader do the same for streams in constant memory. The
// recipient types are the hybrid ML-KEM-768 with X25519 (the default of
// GenerateIdentity), X25519, a passphrase, SSH keys (Ed25519 and RSA), and any
// type of the caller's that implements Recipient and Identity.
//
// # What a file proves
//
// The format detects alteration and truncation. It does not say who wrote a
// file: anyone who knows a recipient can encrypt to it.
//
// This library has not had an independent security audit.
package age

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"

	"recursiveai.org/go/onecrypto/internal/errs"
)

// FileKeySize is the length of the key a recipient wraps.
const FileKeySize = 16

// Stanza is the part of a header addressed to one recipient.
type Stanza struct {
	// Type is the first argument of the stanza and Args are the others. Each is
	// a non-empty string of visible ASCII.
	Type string
	Args []string
	Body []byte
}

// Recipient wraps a file key so that the holder of the matching Identity can
// recover it.
//
// A recipient that resists attack by a quantum computer also implements
// PostQuantum() bool returning true. NewWriter refuses to mix such recipients
// with others, because the file would be no stronger than the weakest of them.
type Recipient interface {
	Wrap(fileKey []byte) ([]*Stanza, error)
}

// Identity recovers a file key. Unwrap is given every stanza of a header,
// ignores those that are not addressed to it and returns ErrNoMatch if none
// is. Any other error stops decryption.
type Identity interface {
	Unwrap(stanzas []*Stanza) (fileKey []byte, err error)
}

// ErrNoMatch means that no stanza of the file is for the identity, or for any
// of the identities given. It matches onecrypto.ErrWrongKey.
var ErrNoMatch = errs.New(errs.ErrWrongKey, "age: no identity matches a recipient of the file")

var (
	errHeaderMAC = errs.New(errs.ErrTampered, "age: the header has been altered")
	errPayload   = errs.New(errs.ErrTampered, "age: the payload has been altered or cut short")
)

func malformed(what string) error { return errs.New(errs.ErrFormat, "age: malformed "+what) }

// EncryptOptions controls encryption. A nil *EncryptOptions is the zero value.
type EncryptOptions struct {
	// Armor writes the file as ASCII, for channels that carry only text.
	Armor bool
}

func isPostQuantum(r Recipient) bool {
	p, ok := r.(interface{ PostQuantum() bool })
	return ok && p.PostQuantum()
}

// NewWriter returns a writer that encrypts what is written to it to every one
// of the recipients and writes the file to dst. The file is complete only when
// Close returns nil; without that, readers report it as cut short. Close does
// not close dst.
//
// It fails if there is no recipient, if a passphrase recipient is not alone,
// and if post-quantum and other recipients are mixed.
func NewWriter(dst io.Writer, to []Recipient, opts *EncryptOptions) (io.WriteCloser, error) {
	if len(to) == 0 {
		return nil, errs.New(errs.ErrWrongKey, "age: no recipient")
	}
	pq := 0
	for _, r := range to {
		if r == nil {
			return nil, errs.New(errs.ErrWrongKey, "age: nil recipient")
		}
		if isPostQuantum(r) {
			pq++
		}
	}
	if pq != 0 && pq != len(to) {
		return nil, errs.New(errs.ErrPolicy, "age: post-quantum and other recipients in one file")
	}
	fileKey := make([]byte, FileKeySize)
	rand.Read(fileKey)
	defer clear(fileKey)

	var stanzas []*Stanza
	for _, r := range to {
		s, err := r.Wrap(bytes.Clone(fileKey))
		if err != nil {
			return nil, err
		}
		stanzas = append(stanzas, s...)
	}
	header, err := marshalHeader(stanzas)
	if err != nil {
		return nil, err
	}
	if scryptNotAlone(stanzas) {
		return nil, errs.New(errs.ErrPolicy, "age: a passphrase recipient must be the only one")
	}
	if header, err = appendMAC(header, fileKey); err != nil {
		return nil, err
	}
	nonce := make([]byte, streamNonceSize)
	rand.Read(nonce)

	w := &writer{dst: dst}
	if opts != nil && opts.Armor {
		w.armor = &armorWriter{dst: dst}
		w.dst = w.armor
	}
	if _, err := w.dst.Write(append(header, nonce...)); err != nil {
		return nil, err
	}
	if w.aead, err = payloadAEAD(fileKey, nonce); err != nil {
		return nil, err
	}
	return w, nil
}

// Encrypt reads src to its end and writes it to dst as a file encrypted to
// every one of the recipients, as [NewWriter] does. After an error, what was
// written to dst is not a complete file.
func Encrypt(dst io.Writer, src io.Reader, to []Recipient, opts *EncryptOptions) error {
	w, err := NewWriter(dst, to, opts)
	if err != nil {
		return err
	}
	if _, err := io.Copy(w, src); err != nil {
		return err
	}
	return w.Close()
}

// EncryptBytes is [Encrypt] for data in memory.
func EncryptBytes(data []byte, to []Recipient, opts *EncryptOptions) ([]byte, error) {
	var out bytes.Buffer
	w, err := NewWriter(&out, to, opts)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(data); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// NewReader opens the header of a file, binary or armored, and returns a reader
// of its content. It returns an error matching ErrNoMatch if no identity fits,
// and onecrypto.ErrTampered if the header has been altered; no payload is
// touched before the header has been checked.
//
// The content is streamed. Every byte the reader returns is authentic, but that
// the content is complete is known only when Read returns io.EOF: a file that
// was cut short or altered further on gives an error matching
// onecrypto.ErrTampered after the good part, and a caller that acts on the
// content must be prepared to discard it.
func NewReader(src io.Reader, identities ...Identity) (io.Reader, error) {
	br, err := open(src)
	if err != nil {
		return nil, err
	}
	h, err := readHeader(br)
	if err != nil {
		return nil, err
	}
	if scryptNotAlone(h.stanzas) {
		return nil, malformed("header: a passphrase stanza beside another")
	}
	if len(identities) == 0 {
		return nil, errs.New(errs.ErrWrongKey, "age: no identity")
	}
	var fileKey []byte
	for _, id := range identities {
		if id == nil {
			return nil, errs.New(errs.ErrWrongKey, "age: nil identity")
		}
		fileKey, err = id.Unwrap(h.stanzas)
		if err == nil {
			break
		}
		if !errors.Is(err, ErrNoMatch) {
			return nil, err
		}
	}
	if err != nil {
		return nil, ErrNoMatch
	}
	defer clear(fileKey)
	if len(fileKey) != FileKeySize {
		return nil, errHeaderMAC
	}
	mac, err := headerMAC(h.signed, fileKey)
	if err != nil {
		return nil, err
	}
	if !hmac.Equal(mac, h.mac) {
		return nil, errHeaderMAC
	}
	nonce := make([]byte, streamNonceSize)
	if _, err := io.ReadFull(br, nonce); err != nil {
		return nil, shortRead(err, malformed("payload: cut short in the nonce"))
	}
	aead, err := payloadAEAD(fileKey, nonce)
	if err != nil {
		return nil, err
	}
	return &reader{src: br, aead: aead}, nil
}

// Decrypt writes the content of a file, binary or armored, to dst.
//
// The output is incomplete until Decrypt returns nil. Content is written as it
// is read: all of it is authentic, but a file that was cut short or altered
// further on gives an error after part of it has been written. Discard the
// output then. [DecryptBytes] returns nothing unless the whole file checks.
// The errors are those of [NewReader].
func Decrypt(dst io.Writer, src io.Reader, identities ...Identity) error {
	r, err := NewReader(src, identities...)
	if err != nil {
		return err
	}
	_, err = io.Copy(dst, r)
	return err
}

// DecryptBytes returns the content of a file. It returns nothing unless the
// whole file checks.
func DecryptBytes(data []byte, identities ...Identity) ([]byte, error) {
	r, err := NewReader(bytes.NewReader(data), identities...)
	if err != nil {
		return nil, err
	}
	// The content is shorter than the file, which is in memory already, so one
	// allocation holds it. ReadFrom wants MinRead octets free to see the end.
	out := bytes.NewBuffer(make([]byte, 0, len(data)+bytes.MinRead))
	if _, err := out.ReadFrom(r); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// ReadHeader returns the stanzas of a file without decrypting it. Nothing in
// them has been authenticated.
func ReadHeader(src io.Reader) ([]*Stanza, error) {
	br, err := open(src)
	if err != nil {
		return nil, err
	}
	h, err := readHeader(br)
	if err != nil {
		return nil, err
	}
	return h.stanzas, nil
}

// shortRead turns the end of the input into the given error and passes other
// errors of the reader through.
func shortRead(err, short error) error {
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return short
	}
	return err
}

func scryptNotAlone(stanzas []*Stanza) bool {
	for _, s := range stanzas {
		if s.Type == scryptType && len(stanzas) > 1 {
			return true
		}
	}
	return false
}

func headerMAC(signed, fileKey []byte) ([]byte, error) {
	key, err := derive(fileKey, nil, "header")
	if err != nil {
		return nil, err
	}
	m := hmac.New(sha256.New, key)
	m.Write(signed)
	return m.Sum(nil), nil
}
