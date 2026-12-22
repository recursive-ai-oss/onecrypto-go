package openpgp

import (
	"slices"

	"recursiveai.org/go/onecrypto/openpgp/packet"
)

// RemovePassphrases takes the protection off every secret key that one of the
// passphrases opens, trying each on each key, since the keys of one certificate
// may be locked differently. It returns how many keys stay locked; those are
// left as they were. The certificate then holds those secrets in the clear.
//
// Each attempt costs a key derivation, so pass only passphrases the caller
// supplied for this certificate.
func (c *Certificate) RemovePassphrases(passphrases ...[]byte) (locked int, err error) {
	list := slices.Clone(c.packets)
	b := &budget{}
	changed := false
	for _, k := range c.Keys() {
		// A stub stands for a key held elsewhere and stays as it is.
		if k.Secret == nil || k.Secret.Protection.Usage == 0 {
			continue
		}
		if s := k.Secret.Protection.S2K; s != nil && s.Type == packet.S2KGNU {
			continue
		}
		opened := false
		for _, pass := range passphrases {
			u := newUnlocker(func(*Key) ([]byte, error) { return pass, nil }, b)
			// Parsing the key shows that the passphrase was the right one.
			if _, err := u.private(k); err != nil {
				continue
			}
			fields, err := u.fields(k)
			if err != nil {
				return 0, err
			}
			s := *k.Secret
			err = lockSecret(&s, fields, nil, nil)
			clear(fields)
			if err != nil {
				return 0, err
			}
			i := slices.IndexFunc(list, func(f *packet.Framed) bool { return f.Packet == k.Secret })
			if i < 0 {
				return 0, errNotOfCertificate
			}
			list[i], changed, opened = &packet.Framed{Packet: &s}, true, true
			break
		}
		if !opened {
			locked++
		}
	}
	if !changed {
		return locked, nil
	}
	return locked, c.replace(list)
}
