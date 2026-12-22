package age

import (
	"bytes"
	"io"
	"strings"

	"recursiveai.org/go/onecrypto/chacha20poly1305"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/sshkey"
)

const (
	maxIdentityFile = 1 << 20
	maxIdentities   = 1024
)

func hpkeSeal(key, nonce, fileKey []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nonce, fileKey, nil), nil
}

func hpkeOpen(key, nonce, body []byte) ([]byte, bool) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, false
	}
	out, err := aead.Open(nil, nonce, body, nil)
	return out, err == nil
}

// ParseRecipient reads a recipient in text form: age1…, age1pq1… or the line of
// an SSH public key.
func ParseRecipient(s string) (Recipient, error) {
	switch {
	case strings.HasPrefix(s, "ssh-"):
		key, err := sshkey.ParseAuthorizedKey([]byte(s))
		if err != nil {
			return nil, err
		}
		r, err := NewSSHRecipient(key)
		if err != nil {
			return nil, err
		}
		return r, nil
	case strings.HasPrefix(strings.ToLower(s), hybridRecipientHRP+"1"):
		r, err := ParseHybridRecipient(s)
		if err != nil {
			return nil, err
		}
		return r, nil
	case strings.HasPrefix(strings.ToLower(s), x25519RecipientHRP+"1"):
		r, err := ParseX25519Recipient(s)
		if err != nil {
			return nil, err
		}
		return r, nil
	}
	return nil, errs.New(errs.ErrFormat, "age: not a recipient of a known kind")
}

// NativeIdentity is an identity of one of the two kinds that have a text form,
// *HybridIdentity and *X25519Identity.
type NativeIdentity interface {
	Identity
	// Recipient returns the public half.
	Recipient() Recipient
	// Encode returns the text form. It is the private key.
	Encode() string
}

// ParseIdentity reads an AGE-SECRET-KEY-1… or AGE-SECRET-KEY-PQ-1… string.
func ParseIdentity(s string) (NativeIdentity, error) {
	hrp, data, ok := decodeBech32(s)
	defer clear(data)
	if ok && len(data) == 32 {
		switch hrp {
		case x25519IdentityHRP:
			id, err := newX25519Identity(data)
			if err != nil {
				return nil, err
			}
			return id, nil
		case hybridIdentityHRP:
			id, err := newHybridIdentity(data)
			if err != nil {
				return nil, err
			}
			return id, nil
		}
	}
	// The input is a secret and stays out of the message.
	return nil, malformed("identity")
}

// ParseIdentities reads an identity file: one identity to a line, with empty
// lines and lines starting with # ignored.
func ParseIdentities(src io.Reader) ([]NativeIdentity, error) {
	data, err := io.ReadAll(io.LimitReader(src, maxIdentityFile+1))
	defer clear(data)
	if err != nil {
		return nil, err
	}
	if len(data) > maxIdentityFile {
		return nil, errs.New(errs.ErrLimit, "age: identity file too large")
	}
	var out []NativeIdentity
	for rest := data; len(rest) > 0; {
		var raw []byte
		raw, rest, _ = bytes.Cut(rest, []byte("\n"))
		raw = bytes.TrimSpace(raw)
		if len(raw) == 0 || raw[0] == '#' {
			continue
		}
		if len(out) >= maxIdentities {
			return nil, errs.New(errs.ErrLimit, "age: too many identities")
		}
		id, err := ParseIdentity(string(raw))
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	if len(out) == 0 {
		return nil, malformed("identity file: no identity")
	}
	return out, nil
}
