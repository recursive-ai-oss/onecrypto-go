package age

import (
	"crypto/ecdh"
	"crypto/rand"

	"recursiveai.org/go/onecrypto/chacha20poly1305"
	"recursiveai.org/go/onecrypto/internal/errs"
)

const (
	x25519Type         = "X25519"
	x25519Info         = "age-encryption.org/v1/X25519"
	x25519RecipientHRP = "age"
	x25519IdentityHRP  = "age-secret-key-"
	wrappedKeySize     = FileKeySize + chacha20poly1305.Overhead
)

// wrapKey encrypts a file key under a key used for nothing else, which is why
// the nonce is zero.
func wrapKey(key, fileKey []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, make([]byte, aead.NonceSize()), fileKey, nil), nil
}

// unwrapKey opens a wrapped file key, whose length the caller has checked: a
// longer one would let one stanza be tried against many keys at once.
func unwrapKey(key, body []byte) ([]byte, bool) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, false
	}
	out, err := aead.Open(nil, make([]byte, aead.NonceSize()), body, nil)
	return out, err == nil
}

// X25519Recipient is an age1… public key.
type X25519Recipient struct{ key *ecdh.PublicKey }

// ParseX25519Recipient reads an age1… string.
func ParseX25519Recipient(s string) (*X25519Recipient, error) {
	hrp, data, ok := decodeBech32(s)
	if !ok || hrp != x25519RecipientHRP || len(data) != 32 {
		return nil, malformed("X25519 recipient")
	}
	key, err := ecdh.X25519().NewPublicKey(data)
	if err != nil {
		return nil, malformed("X25519 recipient")
	}
	return &X25519Recipient{key}, nil
}

// String returns the age1… form.
func (r *X25519Recipient) String() string { return encodeBech32(x25519RecipientHRP, r.key.Bytes()) }

// x25519Share returns a fresh ephemeral key and its shared secret with peer.
func x25519Share(peer *ecdh.PublicKey) (share, secret []byte, err error) {
	e, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, errs.Wrap(errs.ErrUnsupported, "age: X25519", err)
	}
	if secret, err = e.ECDH(peer); err != nil {
		return nil, nil, malformed("recipient: a point of small order")
	}
	return e.PublicKey().Bytes(), secret, nil
}

// Wrap implements Recipient.
func (r *X25519Recipient) Wrap(fileKey []byte) ([]*Stanza, error) {
	share, secret, err := x25519Share(r.key)
	if err != nil {
		return nil, err
	}
	key, err := derive(secret, append(share[:32:32], r.key.Bytes()...), x25519Info)
	if err != nil {
		return nil, err
	}
	body, err := wrapKey(key, fileKey)
	if err != nil {
		return nil, err
	}
	return []*Stanza{{Type: x25519Type, Args: []string{b64.EncodeToString(share)}, Body: body}}, nil
}

// X25519Identity is an AGE-SECRET-KEY-1… private key.
type X25519Identity struct{ key *ecdh.PrivateKey }

// GenerateX25519Identity makes an identity that older age software reads. It
// does not resist a quantum computer; see GenerateIdentity.
func GenerateX25519Identity() (*X25519Identity, error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, errs.Wrap(errs.ErrUnsupported, "age: X25519", err)
	}
	return &X25519Identity{key}, nil
}

func newX25519Identity(data []byte) (*X25519Identity, error) {
	key, err := ecdh.X25519().NewPrivateKey(data)
	if err != nil {
		return nil, malformed("X25519 identity")
	}
	return &X25519Identity{key}, nil
}

// Recipient returns the public half.
func (i *X25519Identity) Recipient() Recipient { return &X25519Recipient{i.key.PublicKey()} }

// String does not show the secret; [X25519Identity.Encode] writes it.
func (X25519Identity) String() string { return "age.X25519Identity" }

// GoString is String.
func (v X25519Identity) GoString() string { return v.String() }

// Encode returns the AGE-SECRET-KEY-1… form. It is the private key.
func (i *X25519Identity) Encode() string {
	return upper(encodeBech32(x25519IdentityHRP, i.key.Bytes()))
}

// stanzaArgs checks the shape of a stanza of a native type: the number and
// size of its arguments and the size of its body.
func stanzaArgs(s *Stanza, sizes []int, body int) ([][]byte, error) {
	if len(s.Args) != len(sizes) || len(s.Body) != body {
		return nil, malformed(s.Type + " stanza")
	}
	out := make([][]byte, len(sizes))
	for i, n := range sizes {
		v, ok := decodeBase64(s.Args[i])
		if !ok || len(v) != n {
			return nil, malformed(s.Type + " stanza")
		}
		out[i] = v
	}
	return out, nil
}

// Unwrap implements Identity.
func (i *X25519Identity) Unwrap(stanzas []*Stanza) ([]byte, error) {
	for _, s := range stanzas {
		if s.Type != x25519Type {
			continue
		}
		args, err := stanzaArgs(s, []int{32}, wrappedKeySize)
		if err != nil {
			return nil, err
		}
		peer, err := ecdh.X25519().NewPublicKey(args[0])
		if err != nil {
			return nil, malformed("X25519 stanza")
		}
		// ECDH fails on the all-zero result, which c2sp.org/age requires.
		secret, err := i.key.ECDH(peer)
		if err != nil {
			return nil, malformed("X25519 stanza: a point of small order")
		}
		key, err := derive(secret, append(args[0], i.key.PublicKey().Bytes()...), x25519Info)
		if err != nil {
			return nil, err
		}
		if fileKey, ok := unwrapKey(key, s.Body); ok {
			return fileKey, nil
		}
	}
	return nil, ErrNoMatch
}
