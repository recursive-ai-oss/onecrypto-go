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

// WriteTo writes the public part of the keyring: what was read, trust packets
// included, with secret keys as their public keys. A secret key or subkey of a
// version that is not known has no public part that can be told apart: it is
// left out with everything that belongs to it, its signatures and, for a
// primary key, its user IDs and subkeys. A keyring that holds no secret key
// data is written byte for byte.
func (k *LegacyKeyring) WriteTo(w io.Writer) (int64, error) { return k.writeTo(w, false) }

// WriteSecretTo writes the keyring as it was read, secret key data included.
func (k *LegacyKeyring) WriteSecretTo(w io.Writer) (int64, error) { return k.writeTo(w, true) }

func (k *LegacyKeyring) writeTo(w io.Writer, secret bool) (int64, error) {
	var b []byte
	var err error
	// What is left out runs to the next key, or for a subkey to the next
	// component (RFC 9580 10.1.5): anything written from behind it would belong
	// to what comes before.
	var noPrimary, noComponent bool
	for _, f := range k.packets {
		t := f.Packet.Tag()
		switch t {
		case packet.TagPublicKey, packet.TagSecretKey:
			noPrimary, noComponent = false, false
		case packet.TagPublicSubkey, packet.TagSecretSubkey, packet.TagUserID, packet.TagUserAttribute:
			noComponent = false
		}
		s, known := f.Packet.(*packet.SecretKey)
		if !secret && !known {
			noPrimary = noPrimary || t == packet.TagSecretKey
			noComponent = noComponent || t == packet.TagSecretSubkey
		}
		if noPrimary || noComponent {
			continue
		}
		if known && !secret {
			b, err = packet.AppendPacket(b, &s.PublicKey)
		} else {
			b, err = packet.Append(b, f)
		}
		if err != nil {
			return 0, err
		}
	}
	n, err := w.Write(b)
	return int64(n), err
}
