package gnupg

import (
	"crypto/rsa"
	"errors"
	"math"
	"math/big"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/sigcheck"
	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/packet"
)

// meter holds what is left of the signature checks of one network.
type meter struct{ checks, failures int }

func (m *meter) check(cost int) error {
	if cost > m.checks {
		return limited("signature check")
	}
	m.checks -= cost
	return nil
}

func (m *meter) failure(cost int) error {
	if cost > m.failures {
		return limited("failed signature check")
	}
	m.failures -= cost
	return nil
}

// certification checks one certification or revocation of target by issuer,
// and counts it. An error means a limit was reached.
func (b *builder) certification(target *openpgp.Certificate, u *openpgp.UserID, s *packet.Signature, issuer *openpgp.Certificate) (bool, error) {
	cost := b.keyCost(issuer)
	hashed := 0
	if u != nil {
		// The user ID is hashed for every check, and may be long.
		hashed = len(u.ID) >> 16
	}
	if err := b.meter.check(cost + hashed); err != nil {
		return false, err
	}
	err := target.VerifyCertification(u, s, issuer, b.o.Policy)
	if errors.Is(err, errs.ErrTampered) {
		return false, b.meter.failure(cost + hashed)
	}
	return err == nil, nil
}

// keyCost is what one check by the primary key counts.
func (b *builder) keyCost(c *openpgp.Certificate) int {
	fp := string(c.Fingerprint())
	cost, ok := b.keyCosts[fp]
	if !ok {
		cost = 1
		k := c.Primary.Public
		switch k.Algorithm {
		case packet.RSA, packet.RSASignOnly, packet.RSAEncryptOnly:
			if len(k.MPIs) >= 2 {
				e := new(big.Int).SetBytes(k.MPIs[1].Bytes)
				if e.IsInt64() && e.Int64() <= math.MaxInt32 {
					cost = sigcheck.Cost(&rsa.PublicKey{N: new(big.Int).SetBytes(k.MPIs[0].Bytes), E: int(e.Int64())})
				}
			}
		}
		b.keyCosts[fp] = cost
	}
	return cost
}

// maxJudgementCost is the most one judgement of a key counts: package openpgp
// stops judging there.
const maxJudgementCost = 8192

// signedCost is what the signatures count that judging c may check: every one
// in its own name on the key and its user IDs, and every revocation of the key
// that a designated revoker may have made. One judgement of the key counts at
// most maxJudgementCost of it; the user IDs are judged one by one, and
// together may count all of it.
func (b *builder) signedCost(c *openpgp.Certificate) int {
	fp := string(c.Fingerprint())
	if cost, ok := b.signed[fp]; ok {
		return cost
	}
	own, revoker := b.keyCost(c), 0
	for _, r := range revokers(c, b.certs) {
		revoker = max(revoker, b.keyCost(r))
	}
	cost := 0
	count := func(sigs []*packet.Signature, hashed int) {
		for _, s := range sigs {
			switch {
			case ownSignature(c.Primary, s):
				cost += own + hashed
			case s.Type == packet.SigKeyRevocation:
				cost += revoker
			}
		}
	}
	count(c.Primary.Signatures, 0)
	for _, u := range c.UserIDs {
		count(u.Signatures, len(u.ID)>>16)
	}
	b.signed[fp] = cost
	return cost
}

// ownSignature reports whether s names the primary key, or nobody, as its
// issuer.
func ownSignature(primary *openpgp.Key, s *packet.Signature) bool {
	fingerprint, id := string(primary.Fingerprint()), primary.KeyID()
	fps, ids := s.Issuers()
	own := len(fps)+len(ids) == 0
	for _, name := range append(fps, ids...) {
		own = own || string(name) == fingerprint || string(name) == string(id[:])
	}
	return own
}
