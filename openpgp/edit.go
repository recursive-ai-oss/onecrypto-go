package openpgp

import "time"

// Generate makes a new certificate with secret keys: a certifying and signing
// primary key and an encryption subkey.
func Generate(opts *GenerateOptions) (*Certificate, error) {
	return nil, notImplemented("key generation")
}

// AddUserID certifies another user ID.
func (c *Certificate) AddUserID(id string, opts *EditOptions) error {
	return notImplemented("key editing")
}

// RevokeUserID revokes a user ID.
func (c *Certificate) RevokeUserID(id string, reason RevocationReason, opts *EditOptions) error {
	return notImplemented("key editing")
}

// AddSubkey generates and binds a subkey of the type for the usage.
func (c *Certificate) AddSubkey(t KeyType, usage Usage, opts *EditOptions) (*Key, error) {
	return nil, notImplemented("key editing")
}

// SetExpiry changes when a key of the certificate expires. A zero expires
// means never.
func (c *Certificate) SetExpiry(k *Key, expires time.Time, opts *EditOptions) error {
	return notImplemented("key editing")
}

// Revoke revokes a key of the certificate; revoking the primary key revokes
// the certificate.
func (c *Certificate) Revoke(k *Key, reason RevocationReason, opts *EditOptions) error {
	return notImplemented("key editing")
}

// RevocationSignature makes a revocation of the certificate to keep for later,
// without applying it.
func (c *Certificate) RevocationSignature(reason RevocationReason, opts *EditOptions) ([]byte, error) {
	return nil, notImplemented("key editing")
}

// Certify signs a user ID of another certificate with this one's primary key.
func (c *Certificate) Certify(other *Certificate, userID string, opts *EditOptions) error {
	return notImplemented("certification")
}

// ChangePassphrase encrypts the secret keys under a new passphrase; nil
// removes the protection. opts.Passphrase gives the old ones.
func (c *Certificate) ChangePassphrase(passphrase []byte, opts *EditOptions) error {
	return notImplemented("key editing")
}

// Merge adds what another copy of the same certificate holds: new user IDs,
// subkeys and signatures.
func (c *Certificate) Merge(other *Certificate) error { return notImplemented("key merging") }

// AutocryptKey returns the minimal certificate for an Autocrypt header of the
// address: the primary key, one user ID and one encryption subkey.
func (c *Certificate) AutocryptKey(address string, at time.Time) (*Certificate, error) {
	return nil, notImplemented("Autocrypt")
}

// ParseAutocryptHeader reads the value of an Autocrypt mail header.
func ParseAutocryptHeader(value string) (address string, cert *Certificate, preferEncrypt bool, err error) {
	return "", nil, false, notImplemented("Autocrypt")
}

// WKDURLs maps a mail address to its Web Key Directory URLs, the advanced
// method's and the direct method's. Nothing is fetched.
func WKDURLs(address string) (advanced, direct string, err error) {
	return "", "", notImplemented("Web Key Directory")
}
