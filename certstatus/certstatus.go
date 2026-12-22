// Package certstatus holds the answers a verification gives about a
// certificate: whether it is trusted and whether it was revoked. The zero
// values claim nothing.
package certstatus

// ChainStatus says whether a signer's certificate is trusted.
type ChainStatus uint8

// The chain statuses.
const (
	// ChainNotChecked means trust was not asked about.
	ChainNotChecked ChainStatus = iota
	// ChainUntrusted means no acceptable path to a root was found.
	ChainUntrusted
	// ChainUnknown means the question could not be decided.
	ChainUnknown
	// ChainTrusted means the certificate chains to one of the roots. It does
	// not say the certificate is unrevoked: see RevocationStatus.
	ChainTrusted
)

// String returns a short lower-case name.
func (s ChainStatus) String() string {
	switch s {
	case ChainUntrusted:
		return "untrusted"
	case ChainUnknown:
		return "unknown"
	case ChainTrusted:
		return "trusted"
	}
	return "not checked"
}

// RevocationStatus says what is known about revocation.
type RevocationStatus uint8

// The revocation statuses.
const (
	RevocationUnknown RevocationStatus = iota
	RevocationGood
	RevocationRevoked
)

// String returns a short lower-case name.
func (s RevocationStatus) String() string {
	switch s {
	case RevocationGood:
		return "good"
	case RevocationRevoked:
		return "revoked"
	}
	return "unknown"
}
