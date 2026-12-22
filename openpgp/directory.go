package openpgp

import "time"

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
