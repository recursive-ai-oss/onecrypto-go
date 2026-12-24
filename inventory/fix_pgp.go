package inventory

import (
	"bytes"
	"encoding/hex"
	"errors"
	"slices"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

// The files a rotation writes beside the new secret key.
const (
	publicSuffix     = ".pub" + sameSuffix
	revocationSuffix = ".revocation" + sameSuffix
)

// rotatePGP moves an OpenPGP secret key to post-quantum algorithms (RFC 9980).
// An encryption target adds a subkey to the key, so that its identity and the
// certifications made of it stay. A signature target needs a new primary key:
// the new key takes over the user IDs and is certified by the old one, whose
// revocation is written beside it for the owner to apply or not.
func (f *fixer) rotatePGP(data []byte) error {
	var encryption, signature openpgp.KeyType
	encrypts := false
	switch f.q.Target {
	case "":
		encrypts, encryption = true, openpgp.MLKEM768X25519
		if f.policy.NewKEM == policy.MLKEM1024 {
			encryption = openpgp.MLKEM1024X448
		}
	case "x25519-ml-kem-768":
		encrypts, encryption = true, openpgp.MLKEM768X25519
	case "x448-ml-kem-1024":
		encrypts, encryption = true, openpgp.MLKEM1024X448
	case "ml-dsa-65", "ml-dsa-65-ed25519":
		signature = openpgp.MLDSA65Ed25519
	case "ml-dsa-87":
		signature = openpgp.MLDSA87Ed448
	default:
		return refuse(UnsupportedTarget, "OpenPGP has no key of the type "+string(f.q.Target))
	}
	// The key reader does not expect a byte order mark before armor.
	if armorOf(data) != nil {
		data = bytes.TrimPrefix(data, []byte("\ufeff"))
	}
	if err := soleArmor(data); err != nil {
		return err
	}
	ring, err := openpgp.ParseCertificates(data, f.q.Limits)
	if err != nil {
		return &FixError{UnsupportedInput, err}
	}
	if len(ring) != 1 || !ring[0].HasSecret() {
		return refuse(UnsupportedInput, "rotating takes a file holding one secret key")
	}
	old := ring[0]
	protected := slices.ContainsFunc(old.Keys(), func(k *openpgp.Key) bool {
		return k.Secret != nil && k.Secret.Protection.Usage != 0
	})
	switch state := old.Primary.State(f.q.Time, f.policy); {
	case state.LimitReached:
		return refuse(UnsupportedInput, "the key could not be judged, a limit was reached: "+state.Reason)
	case !state.Valid:
		return refuse(UnsupportedInput, "the key is not valid: "+state.Reason)
	}
	// Binary files stay binary.
	armor := data[0]&0x80 == 0
	if encrypts {
		return f.addEncryptionSubkey(old, encryption, protected, armor)
	}
	return f.newPGPKey(old, signature, protected, armor)
}

// pgpRefused classifies an error of signing with, or making, an OpenPGP key.
func (f *fixer) pgpRefused(err error) error {
	switch {
	case errors.Is(err, onecrypto.ErrPassphrase) && len(f.q.Password) == 0:
		return refuse(MissingInput, "the key is protected and no password is given")
	case errors.Is(err, onecrypto.ErrPassphrase):
		return refuse(WrongKey, "the password does not open the key")
	}
	return failed(UnsupportedInput, err)
}

func (f *fixer) addEncryptionSubkey(c *openpgp.Certificate, t openpgp.KeyType, protected, armor bool) error {
	algorithm := packet.MLKEM768X25519
	if t == openpgp.MLKEM1024X448 {
		algorithm = packet.MLKEM1024X448
	}
	for _, k := range c.EncryptionKeys(f.q.Time, f.policy) {
		if k.Algorithm() == algorithm {
			f.say("the key already has a post-quantum encryption subkey of this kind: nothing to do")
			return nil
		}
	}
	options := &openpgp.EditOptions{Time: f.q.Time, Policy: f.policy, Passphrase: f.passphraseFunc()}
	if protected {
		// The new subkey is protected like the rest of the key.
		if len(f.q.Password) == 0 {
			return refuse(MissingInput, "the key is protected and no password is given")
		}
		options.NewPassphrase = f.q.Password
	}
	if !protected && len(f.q.NewPassphrase) == 0 {
		f.say("the new private key is written unencrypted, as the old ones are")
	}
	added, err := c.AddSubkey(t, openpgp.UsageEncryptCommunications|openpgp.UsageEncryptStorage, options)
	if err != nil {
		return f.pgpRefused(err)
	}
	if !slices.Contains(c.EncryptionKeys(f.q.Time, f.policy), added) {
		return refuse(UnsupportedTarget, "the policy does not accept the new subkey")
	}
	if len(f.q.NewPassphrase) > 0 {
		if err := c.ChangePassphrase(f.q.NewPassphrase, options); err != nil {
			return f.pgpRefused(err)
		}
	}
	f.say("added a post-quantum encryption subkey; the primary key, which signs and certifies, is unchanged and remains quantum-vulnerable")
	f.say("publish the new certificate, or others will go on encrypting to the old subkeys")
	return f.addCertificate(c, armor)
}

// addCertificate writes a secret key and the certificate to publish.
func (f *fixer) addCertificate(c *openpgp.Certificate, armor bool) error {
	public, err := c.WithoutSecrets()
	if err != nil {
		return failed(UnsupportedTarget, err)
	}
	for _, out := range []struct {
		suffix string
		c      *openpgp.Certificate
		secret bool
	}{{sameSuffix, c, true}, {publicSuffix, public, false}} {
		var data []byte
		armored, write := out.c.Armored, out.c.WriteTo
		if out.secret {
			armored, write = out.c.ArmoredSecret, out.c.WriteSecretTo
		}
		if armor {
			data, err = armored()
		} else {
			var b bytes.Buffer
			_, err = write(&b)
			data = b.Bytes()
		}
		if err != nil {
			return failed(UnsupportedTarget, err)
		}
		f.add(out.suffix, data, out.secret)
	}
	return nil
}

func (f *fixer) newPGPKey(old *openpgp.Certificate, t openpgp.KeyType, protected, armor bool) error {
	if a := old.Primary.Algorithm(); a >= packet.MLDSA65Ed25519 && a <= packet.SLHDSASHAKE256s {
		f.say("the primary key is already post-quantum: nothing to do")
		return nil
	}
	var users []string
	omitted, limited := false, false
	for _, u := range old.UserIDs {
		state := old.UserIDState(u, f.q.Time, f.policy)
		limited = limited || state.LimitReached
		switch {
		case u.ID == "" || state.Signature == nil || state.Revoked || state.Expired:
			omitted = true
		case !slices.Contains(users, u.ID):
			// The first user ID of the new key is its primary one.
			if _, primary := state.Signature.HashedSubpacket(packet.SubPrimaryUserID); primary {
				users = slices.Insert(users, 0, u.ID)
			} else {
				users = append(users, u.ID)
			}
		}
	}
	if len(users) == 0 {
		if limited {
			return refuse(UnsupportedInput, "the key has a user ID that could not be judged, a limit was reached, and no valid one")
		}
		return refuse(UnsupportedInput, "the key has no valid user ID to carry over")
	}
	passphrase, err := f.passphrase(protected)
	if err != nil {
		return err
	}
	next, err := openpgp.Generate(&openpgp.GenerateOptions{UserIDs: users, Type: t, Passphrase: passphrase,
		Time: f.q.Time, Policy: f.policy})
	if err != nil {
		return failed(UnsupportedTarget, err)
	}
	if _, err := next.SigningKey(f.q.Time, f.policy); err != nil {
		return failed(UnsupportedTarget, err)
	}
	options := &openpgp.EditOptions{Time: f.q.Time, Policy: f.policy, Passphrase: f.passphraseFunc()}
	for _, user := range users {
		if err := old.Certify(next, user, options); err != nil {
			return f.pgpRefused(err)
		}
	}
	// 1: the key is superseded, so what it signed before stays valid.
	revocation, err := old.RevocationSignature(openpgp.RevocationReason{Code: 1,
		Text: "superseded by " + hex.EncodeToString(next.Fingerprint())}, options)
	if err != nil {
		return f.pgpRefused(err)
	}
	if armor {
		var b bytes.Buffer
		w, err := packet.NewArmorWriter(&b, packet.ArmorPublicKey, nil)
		if err == nil {
			_, err = w.Write(revocation)
			err = errors.Join(err, w.Close())
		}
		if err != nil {
			return failed(UnsupportedTarget, err)
		}
		revocation = b.Bytes()
	}
	f.say("new post-quantum key with the same user IDs, certified by the old key")
	if omitted {
		f.say("user attributes, and user IDs that are revoked, expired or unsigned, are not carried over")
	}
	f.say("the revocation of the old key is written but not applied: publish it once everyone has the new key")
	if err := f.addCertificate(next, armor); err != nil {
		return err
	}
	// Whoever holds it can revoke the old key.
	f.add(revocationSuffix, revocation, true)
	return nil
}
