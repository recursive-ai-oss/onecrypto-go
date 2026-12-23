package age

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/binary"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/mlkem"
)

// The hybrid recipient is HPKE base mode (RFC 9180) with the MLKEM768-X25519
// KEM, also known as X-Wing, HKDF-SHA256 and ChaCha20-Poly1305.

const (
	hybridType         = "mlkem768x25519"
	hybridInfo         = "age-encryption.org/mlkem768x25519"
	hybridRecipientHRP = "age1pq"
	hybridIdentityHRP  = "age-secret-key-pq-"

	mlkemKeySize    = 1184
	mlkemCipherSize = 1088
	hybridKeySize   = mlkemKeySize + 32
	hybridEncSize   = mlkemCipherSize + 32
	hybridSeedSize  = 32

	// xwingLabel is the combiner label of X-Wing.
	xwingLabel = `\.//^\`
	// hpkeSuite is "HPKE" and the KEM, KDF and AEAD numbers 0x647a, 1 and 3.
	hpkeSuite = "HPKE\x64\x7a\x00\x01\x00\x03"
)

func xwingCombine(ssM, ssX, ctX, pkX []byte) []byte {
	h := sha3.New256()
	for _, p := range [][]byte{ssM, ssX, ctX, pkX, []byte(xwingLabel)} {
		h.Write(p)
	}
	return h.Sum(nil)
}

func labeledExtract(salt []byte, label string, ikm []byte) []byte {
	in := append([]byte("HPKE-v1"+hpkeSuite+label), ikm...)
	out, err := hkdf.Extract(sha256.New, in, salt)
	if err != nil {
		panic("age: HKDF: " + err.Error())
	}
	return out
}

func labeledExpand(prk []byte, label string, info []byte, n int) []byte {
	in := binary.BigEndian.AppendUint16(nil, uint16(n))
	in = append(in, "HPKE-v1"+hpkeSuite+label...)
	out, err := hkdf.Expand(sha256.New, prk, string(append(in, info...)), n)
	if err != nil {
		panic("age: HKDF: " + err.Error())
	}
	return out
}

// hpkeContext returns the key and base nonce of RFC 9180 section 5.1. A stanza
// holds the first message of the context only, so the base nonce is its nonce.
func hpkeContext(shared []byte) (key, nonce []byte) {
	ctx := []byte{0} // mode_base
	ctx = append(ctx, labeledExtract(nil, "psk_id_hash", nil)...)
	ctx = append(ctx, labeledExtract(nil, "info_hash", []byte(hybridInfo))...)
	secret := labeledExtract(shared, "secret", nil)
	return labeledExpand(secret, "key", ctx, 32), labeledExpand(secret, "base_nonce", ctx, 12)
}

// HybridRecipient is an age1pq1… public key, ML-KEM-768 with X25519.
type HybridRecipient struct {
	pq *mlkem.EncapsulationKey
	x  *ecdh.PublicKey
}

func newHybridRecipient(data []byte) (*HybridRecipient, error) {
	if len(data) != hybridKeySize {
		return nil, malformed("hybrid recipient")
	}
	pq, err := mlkem.NewEncapsulationKey(mlkem.MLKEM768(), data[:mlkemKeySize])
	if err != nil {
		return nil, malformed("hybrid recipient")
	}
	x, err := ecdh.X25519().NewPublicKey(data[mlkemKeySize:])
	if err != nil {
		return nil, malformed("hybrid recipient")
	}
	return &HybridRecipient{pq, x}, nil
}

// ParseHybridRecipient reads an age1pq1… string.
func ParseHybridRecipient(s string) (*HybridRecipient, error) {
	hrp, data, ok := decodeBech32(s)
	if !ok || hrp != hybridRecipientHRP {
		return nil, malformed("hybrid recipient")
	}
	return newHybridRecipient(data)
}

// String returns the age1pq1… form.
func (r *HybridRecipient) String() string {
	return encodeBech32(hybridRecipientHRP, append(r.pq.Bytes(), r.x.Bytes()...))
}

// PostQuantum reports true.
func (r *HybridRecipient) PostQuantum() bool { return true }

// Wrap implements Recipient.
func (r *HybridRecipient) Wrap(fileKey []byte) ([]*Stanza, error) {
	ssM, ctM := r.pq.Encapsulate()
	ctX, ssX, err := x25519Share(r.x)
	if err != nil {
		return nil, err
	}
	key, nonce := hpkeContext(xwingCombine(ssM, ssX, ctX, r.x.Bytes()))
	body, err := hpkeSeal(key, nonce, fileKey)
	if err != nil {
		return nil, err
	}
	enc := append(ctM, ctX...)
	return []*Stanza{{Type: hybridType, Args: []string{b64.EncodeToString(enc)}, Body: body}}, nil
}

// HybridIdentity is an AGE-SECRET-KEY-PQ-1… private key.
type HybridIdentity struct {
	// The secrets are behind pointers so that formatting the value shows none.
	seed *[hybridSeedSize]byte
	pq   *mlkem.DecapsulationKey
	x    *ecdh.PrivateKey
}

// GenerateIdentity makes a new identity of the recommended kind, the hybrid of
// ML-KEM-768 and X25519. age 1.3 and later reads files encrypted to it.
func GenerateIdentity() (*HybridIdentity, error) {
	seed := make([]byte, hybridSeedSize)
	rand.Read(seed)
	return newHybridIdentity(seed)
}

func newHybridIdentity(seed []byte) (*HybridIdentity, error) {
	if len(seed) != hybridSeedSize {
		return nil, malformed("hybrid identity")
	}
	expanded := sha3.SumSHAKE256(seed, 96)
	defer clear(expanded)
	pq, err := mlkem.NewDecapsulationKey(mlkem.MLKEM768(), expanded[:64])
	if err != nil {
		return nil, errs.Wrap(errs.ErrFormat, "age: hybrid identity", err)
	}
	x, err := ecdh.X25519().NewPrivateKey(expanded[64:])
	if err != nil {
		return nil, errs.Wrap(errs.ErrFormat, "age: hybrid identity", err)
	}
	return &HybridIdentity{(*[hybridSeedSize]byte)(append([]byte(nil), seed...)), pq, x}, nil
}

// Recipient returns the public half.
func (i *HybridIdentity) Recipient() Recipient {
	r, err := newHybridRecipient(append(i.pq.Public().(*mlkem.EncapsulationKey).Bytes(), i.x.PublicKey().Bytes()...))
	if err != nil {
		panic("age: own public key refused: " + err.Error())
	}
	return r
}

// String does not show the secret; [HybridIdentity.Encode] writes it.
func (HybridIdentity) String() string { return "age.HybridIdentity" }

// GoString is String.
func (v HybridIdentity) GoString() string { return v.String() }

// Encode returns the AGE-SECRET-KEY-PQ-1… form. It is the private key.
func (i *HybridIdentity) Encode() string {
	return upper(encodeBech32(hybridIdentityHRP, i.seed[:]))
}

// Unwrap implements Identity.
func (i *HybridIdentity) Unwrap(stanzas []*Stanza) ([]byte, error) {
	for _, s := range stanzas {
		if s.Type != hybridType {
			continue
		}
		args, err := stanzaArgs(s, []int{hybridEncSize}, wrappedKeySize)
		if err != nil {
			return nil, err
		}
		ctM, ctX := args[0][:mlkemCipherSize], args[0][mlkemCipherSize:]
		ssM, err := i.pq.Decapsulate(ctM)
		if err != nil {
			return nil, malformed("hybrid stanza")
		}
		peer, err := ecdh.X25519().NewPublicKey(ctX)
		if err != nil {
			return nil, malformed("hybrid stanza")
		}
		ssX, err := i.x.ECDH(peer)
		if err != nil {
			return nil, malformed("hybrid stanza: a point of small order")
		}
		key, nonce := hpkeContext(xwingCombine(ssM, ssX, ctX, i.x.PublicKey().Bytes()))
		if fileKey, ok := hpkeOpen(key, nonce, s.Body); ok {
			return fileKey, nil
		}
	}
	return nil, ErrNoMatch
}
