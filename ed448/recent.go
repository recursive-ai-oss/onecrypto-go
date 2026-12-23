package ed448

import (
	"bytes"
	"crypto/subtle"
	"sync/atomic"
)

// Signing hashes the public key, and has to hash the one that belongs to the
// seed: R depends on the seed and the message only, so two signatures made with
// different public keys would give away the secret scalar. The one stored in a
// private key may be wrong, and computing the right one costs as much as the
// rest of a signature. So the public keys computed here are remembered, each
// with a tag of its seed, and a stored one is used only if both match.
//
// The tag is more of the SHAKE256 output that expands the seed, beyond what
// signing uses. It is a hash of the seed, from which the seed cannot be found.

const tagSize = 22

type derived struct {
	tag [tagSize]byte
	pub [PublicKeySize]byte
}

// recent is a small table indexed by a byte of the public key. Entries are
// never changed once stored, and a key that lost its place is computed again.
var recent [32]atomic.Pointer[derived]

func remember(pub, tag []byte) {
	d := new(derived)
	copy(d.tag[:], tag)
	copy(d.pub[:], pub)
	recent[int(d.pub[0])%len(recent)].Store(d)
}

// recall returns the public key of the seed with this tag if it is the claimed
// one and is still remembered, and nil otherwise. What it returns was computed
// here, not copied from the caller. Public keys are compared in variable time
// and tags in constant time.
func recall(claimed, tag []byte) []byte {
	d := recent[int(claimed[0])%len(recent)].Load()
	if d == nil || !bytes.Equal(d.pub[:], claimed) || subtle.ConstantTimeCompare(d.tag[:], tag) != 1 {
		return nil
	}
	return d.pub[:]
}
