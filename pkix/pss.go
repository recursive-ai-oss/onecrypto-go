package pkix

import "crypto"

// PSSRestriction returns what the parameters of an RSASSA-PSS public key hold
// its signatures to (RFC 4055 3.3): the message hash, the hash of the mask
// function MGF1, and the least salt length. restricted is false for a key
// without parameters and for every other kind of key. Parameters that cannot
// be read, or name an unsupported function, give an error.
func (p PublicKeyInfo) PSSRestriction() (hash, mgf crypto.Hash, minSalt int, restricted bool, err error) {
	if !p.Algorithm.Algorithm.Equal(oidRSAPSS) || p.Algorithm.Parameters == nil {
		return 0, 0, 0, false, nil
	}
	s, err := pssParameters(p.Algorithm.Parameters)
	if err != nil {
		return 0, 0, 0, false, err
	}
	return s.hash, s.mgf, s.salt, true, nil
}
