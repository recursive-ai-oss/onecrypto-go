package sigcheck

import (
	"crypto"
	"crypto/rsa"
	"math/bits"
)

// Cost is what one check of a signature by pub counts against a budget of
// signature checks. An ordinary check counts 1: RSA of up to 4096 bits with the
// exponent 65537, and every other algorithm. A larger RSA key or a longer
// exponent counts in proportion to the work, which grows with the square of the
// modulus and with the multiplications the exponent asks for. Whoever made a
// key chose both, so a count of checks alone bounds no time.
func Cost(pub crypto.PublicKey) int {
	k, ok := pub.(*rsa.PublicKey)
	if !ok || k.N == nil || k.E < 2 {
		return 1
	}
	// The bounds keep the product within 64 bits.
	n := uint64(min(k.N.BitLen(), 1<<24))
	e := uint(k.E)
	ops := uint64(bits.Len(e) - 1 + bits.OnesCount(e) - 1)
	// 4096 bits and the 17 operations of 65537 are the unit.
	const unit = 4096 * 4096 * 17
	return int(max(1, (n*n*ops+unit-1)/unit))
}
