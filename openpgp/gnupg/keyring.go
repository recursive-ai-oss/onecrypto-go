package gnupg

import (
	"io"

	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/packet"
)

// RingTrust counts the trust packets GnuPG leaves in a keyring, by what they
// annotate. They are GnuPG's own cache and are never a reason to trust a key.
type RingTrust struct {
	Signatures, KeySources, UserIDSources int
}

// LegacyKeyring is a parsed pubring.gpg, secring.gpg or export stream.
type LegacyKeyring struct {
	Certificates openpgp.Keyring
	RingTrust    RingTrust

	packets []*packet.Framed
}

// ParseKeyring reads a binary keyring. An empty one holds no certificate.
func ParseKeyring(data []byte, l Limits) (*LegacyKeyring, error) {
	l = l.withDefaults()
	k := &LegacyKeyring{}
	if len(data) == 0 {
		return k, nil
	}
	if int64(len(data)) > l.OpenPGP.MaxContentSize {
		return nil, limited("keyring size")
	}
	var err error
	if k.packets, err = packet.Parse(data, l.OpenPGP); err != nil {
		return nil, err
	}
	for _, f := range k.packets {
		if f.Packet.Tag() != packet.TagTrust {
			continue
		}
		body, err := f.Packet.AppendBody(nil)
		if err != nil {
			return nil, err
		}
		// Two octets of flags, "gpg" and the kind.
		if len(body) < 6 || string(body[2:5]) != "gpg" {
			continue
		}
		switch body[5] {
		case 0:
			k.RingTrust.Signatures++
		case 1:
			k.RingTrust.KeySources++
		case 2:
			k.RingTrust.UserIDSources++
		}
	}
	if k.Certificates, err = openpgp.ParseCertificates(data, l.OpenPGP); err != nil {
		return nil, err
	}
	return k, nil
}

// WriteTo writes the keyring as it was read, trust packets and secret key data
// included.
func (k *LegacyKeyring) WriteTo(w io.Writer) (int64, error) {
	var b []byte
	var err error
	for _, f := range k.packets {
		if b, err = packet.Append(b, f); err != nil {
			return 0, err
		}
	}
	n, err := w.Write(b)
	return int64(n), err
}
