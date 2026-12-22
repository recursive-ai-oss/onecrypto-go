package pkix

import (
	"crypto"
	"time"

	"recursiveai.org/go/onecrypto/policy"
)

// CheckSignatureAlgorithm judges, before or without a signature to verify,
// whether p allows key and the signature algorithm alg for use at the instant
// at: the key, the digest the algorithm names and, for RSASSA-PSS, the digest
// of its mask. The worst of those decisions is returned. A nil policy is
// Standard and a zero at the present. An error means that alg is malformed or
// not supported.
func CheckSignatureAlgorithm(p *policy.Policy, alg AlgorithmIdentifier, key crypto.PublicKey, use policy.Use, at time.Time) (policy.Decision, error) {
	s, err := schemeOf(alg)
	if err != nil {
		return policy.Decision{}, err
	}
	worst := p.CheckKey(key, use, at)
	for _, h := range []crypto.Hash{s.hash, s.mgf} {
		if h == 0 {
			continue
		}
		if d := p.Check(policy.HashAlgorithm(h), use, at); d.Verdict < worst.Verdict {
			if d.Advisory == "" {
				d.Advisory = worst.Advisory
			}
			worst = d
		}
	}
	return worst, nil
}
