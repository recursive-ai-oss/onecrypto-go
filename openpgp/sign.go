package openpgp

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"io"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/ed448"
)

// DigestAlgorithm returns the digest the signer's signatures use, so that it
// can be named ahead of the data (the micalg of RFC 3156). opts may be nil.
func (s Signer) DigestAlgorithm(opts *SignOptions) (crypto.Hash, error) {
	var o SignOptions
	if opts != nil {
		o = *opts
	}
	if s.Certificate == nil {
		return 0, malformed("signer: no certificate")
	}
	at := o.Time
	if at.IsZero() {
		at = time.Now()
	}
	k := s.Key
	if k == nil {
		var err error
		if k, err = s.Certificate.SigningKey(at, o.Policy); err != nil {
			return 0, err
		}
	}
	if s.Digest != 0 {
		switch s.Digest {
		case crypto.SHA256, crypto.SHA384, crypto.SHA512, crypto.SHA3_256, crypto.SHA3_512:
			return s.Digest, nil
		}
		return 0, unsupported("this digest for new signatures")
	}
	pub, err := publicKey(k.Public)
	if err != nil {
		return 0, err
	}
	return defaultDigest(pub), nil
}

// defaultDigest is the digest of new signatures by a key, of the strength of
// its curve.
func defaultDigest(pub crypto.PublicKey) crypto.Hash {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P384():
			return crypto.SHA384
		case elliptic.P521():
			return crypto.SHA512
		}
	case *brainpool.PublicKey:
		switch k.Curve().Size() {
		case 48:
			return crypto.SHA384
		case 64:
			return crypto.SHA512
		}
	case ed448.PublicKey:
		return crypto.SHA512
	}
	return crypto.SHA256
}

// MICAlg returns the micalg parameter of a PGP/MIME signature by these
// signers, such as "pgp-sha256" (RFC 3156 5). opts may be nil.
func MICAlg(opts *SignOptions, signers ...Signer) (string, error) {
	var names []string
	for _, s := range signers {
		h, err := s.DigestAlgorithm(opts)
		if err != nil {
			return "", err
		}
		n := "pgp-" + strings.ToLower(strings.Replace(h.String(), "SHA-", "sha", 1))
		if !strings.Contains(","+strings.Join(names, ",")+",", ","+n+",") {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return "", malformed("signer list: empty")
	}
	return strings.Join(names, ","), nil
}

// Sign writes an inline signed message of src to dst.
func Sign(dst io.Writer, src io.Reader, signers []Signer, opts *SignOptions) error {
	return notImplemented("signing")
}

// SignBytes is Sign for data in memory.
func SignBytes(data []byte, signers []Signer, opts *SignOptions) ([]byte, error) {
	var b bytes.Buffer
	if err := Sign(&b, bytes.NewReader(data), signers, opts); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// SignDetached writes signatures of src, without src, to dst.
func SignDetached(dst io.Writer, src io.Reader, signers []Signer, opts *SignOptions) error {
	return notImplemented("signing")
}

// SignCleartext writes a cleartext signed message (RFC 9580 7).
func SignCleartext(dst io.Writer, src io.Reader, signers []Signer, opts *SignOptions) error {
	return notImplemented("signing")
}
