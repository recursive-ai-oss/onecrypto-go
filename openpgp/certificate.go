package openpgp

import (
	"slices"
	"time"

	"recursiveai.org/go/onecrypto/openpgp/packet"
)

// Certificate is a transferable public or secret key (RFC 9580 10): a primary
// key, its user IDs and its subkeys, with the signatures that bind them. A
// certificate as read says nothing until it is judged at a time: see
// [Key.State]. It must not be changed while it is in use.
//
// A certificate keeps which of its keys' signatures have verified and, for a
// secret key of any kind that no passphrase protects, the private key built
// from it, so that later calls do not repeat that work. Both are filed under
// the exact octets they came from; policy, time and revocation are judged on
// every call. A built private key stays in memory as long as the certificate
// does, also if the secret data is wiped or removed afterwards.
type Certificate struct {
	// Primary is the certifying key, whose fingerprint names the certificate.
	Primary *Key
	Subkeys []*Key
	UserIDs []*UserID

	packets []*packet.Framed // as read, for writing back
	// junk is found when the certificate is first judged: see junkAmong.
	junk *junkMarks
}

// Key is one component key of a certificate.
type Key struct {
	Public *packet.PublicKey
	// Secret is nil for a public key. Its fields may be encrypted.
	Secret *packet.SecretKey
	// Signatures are those that follow the key, as read and not yet checked.
	Signatures []*packet.Signature

	cert        *Certificate
	fingerprint []byte // computed once when read
	keyID       [8]byte
	// memo is made when the key is read.
	memo *keyMemo
}

// Certificate returns the certificate the key belongs to.
func (k *Key) Certificate() *Certificate { return k.cert }

// IsPrimary reports whether k is the primary key.
func (k *Key) IsPrimary() bool { return k.cert != nil && k.cert.Primary == k }

// Fingerprint returns the key's fingerprint.
func (k *Key) Fingerprint() []byte {
	if k.fingerprint != nil {
		return slices.Clone(k.fingerprint)
	}
	return k.Public.Fingerprint()
}

// KeyID returns the 8-octet key ID, which is short enough to collide on
// purpose: identify keys by fingerprint.
func (k *Key) KeyID() [8]byte {
	if k.fingerprint != nil {
		return k.keyID
	}
	return k.Public.KeyID()
}

// Algorithm returns the public-key algorithm.
func (k *Key) Algorithm() packet.PublicKeyAlgorithm { return k.Public.Algorithm }

// Version returns the key version.
func (k *Key) Version() int { return int(k.Public.Version) }

// Created returns the key's creation time.
func (k *Key) Created() time.Time { return time.Unix(int64(k.Public.Created), 0).UTC() }

// UserID is a user ID or user attribute of a certificate.
type UserID struct {
	// ID is the text of a user ID, not checked to be UTF-8; empty for an
	// attribute. It is a claim by the key holder until certified by someone
	// you trust.
	ID string
	// Attribute is set instead for a user attribute.
	Attribute *packet.UserAttribute
	// Signatures are those that follow, as read and not yet checked.
	Signatures []*packet.Signature
}

// Fingerprint returns the fingerprint of the primary key.
func (c *Certificate) Fingerprint() []byte { return c.Primary.Fingerprint() }

// Keys returns the primary key followed by the subkeys.
func (c *Certificate) Keys() []*Key { return append([]*Key{c.Primary}, c.Subkeys...) }

// HasSecret reports whether any key carries secret key data.
func (c *Certificate) HasSecret() bool {
	for _, k := range c.Keys() {
		if k.Secret != nil {
			return true
		}
	}
	return false
}

// Usage is what a key may do (RFC 9580 5.2.3.29).
type Usage uint8

// The usages.
const (
	UsageCertify Usage = 1 << iota
	UsageSign
	UsageEncryptCommunications
	UsageEncryptStorage
	UsageAuthenticate
)

// KeyState is a key as judged at one instant.
type KeyState struct {
	// Valid reports that the key is bound, not expired and not revoked.
	Valid bool
	// Usage and Expires are set for a valid key. A zero Expires means never.
	Usage   Usage
	Expires time.Time
	// Revoked reports a revocation in force at that instant. A hard
	// revocation (a compromised key, or no reason given) holds at any time.
	Revoked bool
	// LimitReached reports that judging the key stopped at a bound on the work
	// (see [Key.State]), and that Valid is false for that reason. The key was
	// found neither sound nor revoked: Revoked is false. Verifying, encrypting
	// and signing that fail for such a key give an error matching
	// onecrypto.ErrLimit.
	LimitReached bool
	// UncheckedRevocation reports a revocation in the name of a designated
	// revoker whose certificate was not given, or who may be named by a
	// signature left unread for a bound, so that it could be neither
	// honoured nor dismissed. Obtain that certificate and judge again.
	UncheckedRevocation bool
	// Reason says why the key is not valid.
	Reason string
	// Signature is the self-signature or binding the answer comes from.
	Signature *packet.Signature
}

// Keyring is a set of certificates.
//
// A call that is given several certificates of one primary key, in one keyring
// or in several, puts them together as [ReadCertificates] does, so that a
// revocation in any of them holds. The certificates given are not changed.
type Keyring []*Certificate
