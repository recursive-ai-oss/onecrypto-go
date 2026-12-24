package openpgp

import (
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
	// bad are those found not to, with what the check said.
	bad map[[sha256.Size]byte]error
	// private is the private key last built from unprotected secret data.
	private atomic.Pointer[builtKey]
}

// builtKey is a private key as parsePrivate returned it. It is shared by the
// calls that find it, none of which may change or wipe it.
type builtKey struct {
	from [sha256.Size]byte
	key  any
}

// maxGoodSignatures and maxBadSignatures bound the memory of one key: past
// them, signatures are verified each time. There are more bad ones, since
// anyone can add them to a certificate and each judgement would meet them again.
const (
	maxGoodSignatures = 64
	maxBadSignatures  = 1 << 15
)

// recall returns what checking the signature of id found, if that is kept.
func (m *keyMemo) recall(id [sha256.Size]byte) (known bool, failure error) {
	if m == nil {
		return false, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.good[id]; ok {
		return true, nil
	}
	failure, known = m.bad[id]
	return known, failure
}

func (m *keyMemo) remember(id [sha256.Size]byte, failure error) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if failure != nil {
		if len(m.bad) >= maxBadSignatures {
			return
		}
		if m.bad == nil {
			m.bad = map[[sha256.Size]byte]error{}
		}
		m.bad[id] = failure
		return
	}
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

// privateKey is parsePrivate for a key held unprotected. Building one derives
// the public key from the secret, or checks an RSA key's values against each
// other, which costs about as much as using the key, so the result is kept for
// as long as the public key and the secret fields are the same. The built key,
// of whatever kind, stays in memory as long as the certificate does, also if
// the secret data is wiped or removed afterwards.
func (m *keyMemo) privateKey(pub *packet.PublicKey, fields []byte) (any, error) {
	h := sha256.New()
	h.Write([]byte{pub.Version, byte(pub.Algorithm)})
	hashField(h, pub.Curve)
	hashMPIs(h, pub.MPIs)
	hashField(h, pub.Raw)
	hashField(h, pub.KEM)
	hashField(h, fields)
	var from [sha256.Size]byte
	h.Sum(from[:0])
	if b := m.private.Load(); b != nil && subtle.ConstantTimeCompare(b.from[:], from[:]) == 1 {
		return b.key, nil
	}
	key, err := parsePrivate(pub, fields)
	if err == nil {
		m.private.Store(&builtKey{from: from, key: key})
	}
	return key, err
}
