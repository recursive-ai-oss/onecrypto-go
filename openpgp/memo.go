package openpgp

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"hash"
	"sync"
	"sync/atomic"

	"recursiveai.org/go/onecrypto/openpgp/packet"
)

// keyMemo keeps, for one key as read, results that depend on nothing but the
// octets they are filed under. A caller who changes a key or a signature
// changes the octets, so an old result cannot answer for it; policy, time,
// revocation and every bound are judged afresh on each call. A nil keyMemo
// keeps nothing.
type keyMemo struct {
	mu sync.Mutex
	// good are the signatures of this key whose value was found to verify.
	good map[[sha256.Size]byte]struct{}
	// rsa is the private key last built from unprotected secret data.
	rsa atomic.Pointer[builtRSA]
}

type builtRSA struct {
	from [sha256.Size]byte
	key  *rsa.PrivateKey
}

// maxGoodSignatures bounds the memory of one key: past it, signatures are
// verified each time.
const maxGoodSignatures = 64

func (m *keyMemo) verified(id [sha256.Size]byte) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.good[id]
	return ok
}

func (m *keyMemo) remember(id [sha256.Size]byte) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.good) >= maxGoodSignatures {
		return
	}
	if m.good == nil {
		m.good = map[[sha256.Size]byte]struct{}{}
	}
	m.good[id] = struct{}{}
}

// hashField adds b with its length, so that no two lists of fields hash alike.
func hashField(h hash.Hash, b []byte) {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(b)))
	h.Write(n[:])
	h.Write(b)
}

func hashMPIs(h hash.Hash, m []packet.MPI) {
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(m))))
	for _, x := range m {
		hashField(h, x.Bytes)
	}
}

// signatureID names everything signatureHolds reads.
func signatureID(key *packet.PublicKey, s *packet.Signature, digest []byte) (id [sha256.Size]byte) {
	h := sha256.New()
	h.Write([]byte{key.Version, byte(key.Algorithm), byte(s.Hash)})
	hashField(h, key.Curve)
	hashMPIs(h, key.MPIs)
	hashField(h, key.Raw)
	hashField(h, digest)
	hashMPIs(h, s.MPIs)
	hashField(h, s.Raw)
	h.Sum(id[:0])
	return id
}

// rsaPrivate is parsePrivate for an RSA key held unprotected. Building one
// checks the private values against each other, which costs about as much as
// using the key, so the result is kept for as long as the public values and
// the secret fields are the same. The secret is in memory in the clear for as
// long as the certificate is, so keeping it built exposes nothing more.
func (m *keyMemo) rsaPrivate(pub *packet.PublicKey, fields []byte) (any, error) {
	h := sha256.New()
	h.Write([]byte{byte(pub.Algorithm)})
	hashMPIs(h, pub.MPIs)
	hashField(h, fields)
	var from [sha256.Size]byte
	h.Sum(from[:0])
	if b := m.rsa.Load(); b != nil && subtle.ConstantTimeCompare(b.from[:], from[:]) == 1 {
		return b.key, nil
	}
	key, err := parsePrivate(pub, fields)
	if k, ok := key.(*rsa.PrivateKey); ok && err == nil {
		m.rsa.Store(&builtRSA{from: from, key: k})
	}
	return key, err
}
