package age

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"math/big"
	"slices"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/sshkey"
)

// The two recipient types for SSH keys, as the age tool defines them. A stanza
// names its key by the first four bytes of the SHA-256 of the public key blob.

const (
	rsaType     = "ssh-rsa"
	ed25519Type = "ssh-ed25519"
	rsaLabel    = "age-encryption.org/v1/ssh-rsa"
	edInfo      = "age-encryption.org/v1/ssh-ed25519"
	minRSABits  = 2048
)

func sshTag(blob []byte) string {
	sum := sha256.Sum256(blob)
	return b64.EncodeToString(sum[:4])
}

// SSHRecipient encrypts to an SSH public key.
type SSHRecipient struct {
	key *sshkey.PublicKey
	rsa *rsa.PublicKey
	x   *ecdh.PublicKey // the Montgomery form of an Ed25519 key
}

// NewSSHRecipient returns a recipient for an Ed25519 key or an RSA key of at
// least 2048 bits. A file encrypted to it carries a short tag of the key, so
// that it can be linked to its owner.
func NewSSHRecipient(key *sshkey.PublicKey) (*SSHRecipient, error) {
	if key == nil {
		return nil, errs.New(errs.ErrWrongKey, "age: nil SSH key")
	}
	switch pub := key.Key().(type) {
	case *rsa.PublicKey:
		if key.Type != sshkey.KeyTypeRSA {
			break
		}
		if pub.N.BitLen() < minRSABits {
			return nil, errs.New(errs.ErrPolicy, "age: RSA key under 2048 bits")
		}
		return &SSHRecipient{key: key, rsa: pub}, nil
	case ed25519.PublicKey:
		if key.Type != sshkey.KeyTypeED25519 {
			break
		}
		x, err := montgomery(pub)
		if err != nil {
			return nil, err
		}
		return &SSHRecipient{key: key, x: x}, nil
	}
	return nil, errs.New(errs.ErrUnsupported, "age: only Ed25519 and RSA SSH keys can be recipients")
}

// montgomery maps an Ed25519 public key to the X25519 key of the same scalar,
// u = (1+y)/(1-y) (RFC 7748 4.1). The values are public.
func montgomery(pub ed25519.PublicKey) (*ecdh.PublicKey, error) {
	bad := malformed("Ed25519 public key")
	if len(pub) != ed25519.PublicKeySize {
		return nil, bad
	}
	be := bytes.Clone(pub)
	be[31] &= 0x7f
	slices.Reverse(be)
	one := big.NewInt(1)
	p := new(big.Int).Sub(new(big.Int).Lsh(one, 255), big.NewInt(19))
	y := new(big.Int).SetBytes(be)
	if y.Cmp(p) >= 0 || y.Cmp(one) == 0 {
		return nil, bad
	}
	den := new(big.Int).Mod(new(big.Int).Sub(one, y), p)
	u := new(big.Int).Mul(new(big.Int).Add(one, y), den.ModInverse(den, p))
	out := u.Mod(u, p).FillBytes(make([]byte, 32))
	slices.Reverse(out)
	k, err := ecdh.X25519().NewPublicKey(out)
	if err != nil {
		return nil, bad
	}
	return k, nil
}

// edTweak is the scalar that binds the exchange to the SSH key, so that the
// X25519 key derived from a signing key is used for nothing else.
func edTweak(blob []byte) (*ecdh.PrivateKey, error) {
	scalar, err := derive(nil, blob, edInfo)
	if err != nil {
		return nil, err
	}
	return ecdh.X25519().NewPrivateKey(scalar)
}

// tweaked applies the tweak to a shared secret.
func tweaked(blob, secret []byte) ([]byte, error) {
	t, err := edTweak(blob)
	if err != nil {
		return nil, err
	}
	p, err := ecdh.X25519().NewPublicKey(secret)
	if err != nil {
		return nil, err
	}
	return t.ECDH(p)
}

// Key returns the SSH key.
func (r *SSHRecipient) Key() *sshkey.PublicKey { return r.key }

// Wrap implements Recipient.
func (r *SSHRecipient) Wrap(fileKey []byte) ([]*Stanza, error) {
	tag := sshTag(r.key.Blob)
	if r.rsa != nil {
		body, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, r.rsa, fileKey, []byte(rsaLabel))
		if err != nil {
			return nil, errs.Wrap(errs.ErrUnsupported, "age: RSA", err)
		}
		return []*Stanza{{Type: rsaType, Args: []string{tag}, Body: body}}, nil
	}
	share, secret, err := x25519Share(r.x)
	if err != nil {
		return nil, err
	}
	if secret, err = tweaked(r.key.Blob, secret); err != nil {
		if errors.Is(err, errs.ErrPolicy) {
			return nil, err
		}
		return nil, malformed("SSH recipient")
	}
	wrapping, err := derive(secret, append(share[:32:32], r.x.Bytes()...), edInfo)
	if err != nil {
		return nil, err
	}
	body, err := wrapKey(wrapping, fileKey)
	if err != nil {
		return nil, err
	}
	return []*Stanza{{Type: ed25519Type, Args: []string{tag, b64.EncodeToString(share)}, Body: body}}, nil
}

// SSHIdentity decrypts with an SSH private key.
type SSHIdentity struct {
	recipient *SSHRecipient
	rsa       crypto.Decrypter
	x         *ecdh.PrivateKey
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (SSHIdentity) String() string { return "age.SSHIdentity" }

// GoString does the same for %#v.
func (v SSHIdentity) GoString() string { return v.String() }

// NewSSHIdentity returns an identity for an ed25519.PrivateKey, an
// *rsa.PrivateKey or any other crypto.Decrypter with an *rsa.PublicKey that
// does OAEP with a label, such as a key in a hardware token.
//
// A key read from an OpenSSH file is the Key field of what
// sshkey.ParsePrivateKey returns.
func NewSSHIdentity(key crypto.PrivateKey) (*SSHIdentity, error) {
	var public crypto.PublicKey
	id := &SSHIdentity{}
	switch k := key.(type) {
	case ed25519.PrivateKey:
		if len(k) != ed25519.PrivateKeySize {
			return nil, malformed("Ed25519 private key")
		}
		// RFC 8032 5.1.5: the scalar is the first half of the hash of the seed.
		h := sha512.Sum512(k.Seed())
		defer clear(h[:])
		x, err := ecdh.X25519().NewPrivateKey(h[:32])
		if err != nil {
			return nil, malformed("Ed25519 private key")
		}
		id.x, public = x, k.Public()
	case crypto.Decrypter:
		if _, ok := k.Public().(*rsa.PublicKey); !ok {
			return nil, errs.New(errs.ErrUnsupported, "age: only Ed25519 and RSA SSH keys can be identities")
		}
		id.rsa, public = k, k.Public()
	default:
		return nil, errs.New(errs.ErrUnsupported, "age: only Ed25519 and RSA SSH keys can be identities")
	}
	pub, err := sshkey.NewPublicKey(public)
	if err != nil {
		return nil, err
	}
	if id.recipient, err = NewSSHRecipient(pub); err != nil {
		return nil, err
	}
	// The Ed25519 public key came from the private one, so the two forms of the
	// X25519 key agree.
	if id.x != nil && !id.x.PublicKey().Equal(id.recipient.x) {
		return nil, malformed("Ed25519 private key")
	}
	return id, nil
}

// Recipient returns the public half.
func (i *SSHIdentity) Recipient() Recipient { return i.recipient }

// Unwrap implements Identity.
func (i *SSHIdentity) Unwrap(stanzas []*Stanza) ([]byte, error) {
	blob := i.recipient.key.Blob
	tag := sshTag(blob)
	for _, s := range stanzas {
		switch {
		case s.Type == rsaType && i.rsa != nil:
			if len(s.Args) != 1 {
				return nil, malformed("ssh-rsa stanza")
			}
			if s.Args[0] != tag {
				continue
			}
			out, err := i.rsa.Decrypt(rand.Reader, s.Body, &rsa.OAEPOptions{Hash: crypto.SHA256, Label: []byte(rsaLabel)})
			if err == nil && len(out) == FileKeySize {
				return out, nil
			}
		case s.Type == ed25519Type && i.x != nil:
			if len(s.Args) != 2 || len(s.Body) != wrappedKeySize {
				return nil, malformed("ssh-ed25519 stanza")
			}
			if s.Args[0] != tag {
				continue
			}
			share, ok := decodeBase64(s.Args[1])
			if !ok || len(share) != 32 {
				return nil, malformed("ssh-ed25519 stanza")
			}
			peer, err := ecdh.X25519().NewPublicKey(share)
			if err != nil {
				return nil, malformed("ssh-ed25519 stanza")
			}
			secret, err := i.x.ECDH(peer)
			if err == nil {
				secret, err = tweaked(blob, secret)
			}
			if errors.Is(err, errs.ErrPolicy) {
				return nil, err
			}
			if err != nil {
				return nil, malformed("ssh-ed25519 stanza: a point of small order")
			}
			key, err := derive(secret, append(share, i.x.PublicKey().Bytes()...), edInfo)
			if err != nil {
				return nil, err
			}
			if fileKey, ok := unwrapKey(key, s.Body); ok {
				return fileKey, nil
			}
		}
	}
	return nil, ErrNoMatch
}
