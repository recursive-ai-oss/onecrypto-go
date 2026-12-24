package main

// Subcommands about the implementation and about keys and certificates (draft
// 5.1 to 5.3).

import (
	"bytes"
	"errors"
	"fmt"
	"runtime/debug"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/gnupg"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

const (
	specification = "draft-dkg-openpgp-stateless-cli-16"
	sopvVersion   = "1.2"
)

func init() {
	noArmor := func(more map[string]option) map[string]option {
		if more == nil {
			more = map[string]option{}
		}
		more["no-armor"] = flag
		return more
	}
	subcommands["version"] = subcommand{verification: true, run: version,
		options: map[string]option{"backend": flag, "extended": flag, "sop-spec": flag, "sopv": flag}}
	subcommands["list-profiles"] = subcommand{run: listProfiles}
	subcommands["generate-key"] = subcommand{run: generateKey,
		options: noArmor(map[string]option{"with-key-password": single, "profile": single, "signing-only": flag})}
	subcommands["change-key-password"] = subcommand{run: changeKeyPassword,
		options: noArmor(map[string]option{"new-key-password": single, "old-key-password": repeated})}
	subcommands["revoke-key"] = subcommand{run: revokeKey, options: noArmor(map[string]option{"with-key-password": repeated})}
	subcommands["extract-cert"] = subcommand{run: extractCert, options: noArmor(nil)}
	subcommands["update-key"] = subcommand{run: updateKey, options: noArmor(map[string]option{
		"signing-only": flag, "revoke-deprecated-keys": flag, "no-added-capabilities": flag,
		"with-key-password": repeated, "merge-certs": repeated})}
	subcommands["merge-certs"] = subcommand{run: mergeCerts, options: noArmor(nil)}
	subcommands["certify-userid"] = subcommand{run: certifyUserID, options: noArmor(map[string]option{
		"userid": repeated, "with-key-password": repeated, "no-require-self-sig": flag})}
	subcommands["validate-userid"] = subcommand{verification: true, run: validateUserID,
		options: map[string]option{"addr-spec-only": flag, "validate-at": single}}
}

func versionLine() string {
	v := "devel"
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		v = info.Main.Version
	}
	return "onecrypto " + v
}

func version(in *invocation) error {
	if len(in.values) > 1 {
		return fail(exitIncompatibleOptions, "one version option at a time")
	}
	if len(in.args) != 0 {
		return fail(exitUnsupportedOption, "version takes no arguments")
	}
	line := versionLine()
	switch {
	case in.has("extended"):
		line += "\nOpenPGP and cryptography: " + versionLine()
		if info, ok := debug.ReadBuildInfo(); ok {
			line += "\n" + info.GoVersion
		}
	case in.has("sop-spec"):
		line = specification
	case in.has("sopv"):
		line = sopvVersion
	}
	_, err := fmt.Fprintln(in.env.stdout, line)
	return err
}

// The profiles, the default first.
var profiles = map[string][]string{
	"generate-key": {
		"default: version 4 keys, Ed25519 and X25519",
		"rfc9580: version 6 keys, Ed25519 and X25519",
		"rfc9980: ML-DSA-65+Ed25519 and ML-KEM-768+X25519",
		"rfc9980-high: ML-DSA-87+Ed448 and ML-KEM-1024+X448",
	},
	"encrypt": {
		"default: the format every recipient reads",
		"rfc9580: AEAD encryption (version 2 protected data) whatever the recipients say",
	},
}

// keyProfiles are the post-quantum profiles of generate-key. The list of
// profiles, which may name four (draft 7.12), leaves out the SLH-DSA ones.
var keyProfiles = map[string]openpgp.KeyType{
	"rfc9980":          openpgp.MLDSA65Ed25519,
	"rfc9980-high":     openpgp.MLDSA87Ed448,
	"rfc9980-slh-128s": openpgp.SLHDSA128s,
	"rfc9980-slh-128f": openpgp.SLHDSA128f,
	"rfc9980-slh-256s": openpgp.SLHDSA256s,
}

func listProfiles(in *invocation) error {
	if len(in.args) != 1 {
		return fail(exitMissingArgument, "list-profiles takes a subcommand")
	}
	list, ok := profiles[in.args[0]]
	if !ok {
		return fail(exitUnsupportedProfile, "%s takes no profile", in.args[0])
	}
	_, err := fmt.Fprintln(in.env.stdout, strings.Join(list, "\n"))
	return err
}

// profile returns "default" or "rfc9580". The reserved names of draft 6.4 are
// aliases, security standing for the newer form where it can be read.
func (in *invocation) profile(security string) (string, error) {
	switch p := in.value("profile", "default"); p {
	case "default", "rfc9580":
		return p, nil
	case "performance", "compatibility":
		return "default", nil
	case "security":
		return security, nil
	default:
		return "", fail(exitUnsupportedProfile, "unsupported profile %q", p)
	}
}

func generateKey(in *invocation) error {
	opts := &openpgp.GenerateOptions{UserIDs: in.args, SigningOnly: in.has("signing-only")}
	var profile string
	if t, ok := keyProfiles[in.value("profile", "")]; ok {
		opts.Type, opts.Version = t, 6
	} else {
		var err error
		if profile, err = in.profile("rfc9580"); err != nil {
			return err
		}
	}
	for _, id := range in.args {
		if !utf8.ValidString(id) {
			return fail(exitExpectedText, "a user ID is not UTF-8")
		}
	}
	// Only a version 6 key can do without a user ID (RFC 9580 10.1).
	if profile == "rfc9580" || len(in.args) == 0 {
		opts.Version = 6
	}
	if in.has("with-key-password") {
		var err error
		if opts.Passphrase, err = in.newPassword(in.value("with-key-password", "")); err != nil {
			return err
		}
	}
	key, err := openpgp.Generate(opts)
	if err != nil {
		return as(exitBadData, err)
	}
	return in.writeCerts(packet.ArmorPrivateKey, openpgp.Keyring{key})
}

// stdinKeys reads the KEYS on standard input.
func (in *invocation) stdinKeys() (openpgp.Keyring, error) {
	if len(in.args) != 0 {
		return nil, fail(exitUnsupportedOption, "unexpected argument %q", in.args[0])
	}
	data, err := in.data()
	if err != nil {
		return nil, err
	}
	return parseKeyring(data, true)
}

func changeKeyPassword(in *invocation) error {
	old, err := in.passwords("old-key-password")
	if err != nil {
		return err
	}
	var password []byte
	if in.has("new-key-password") {
		if password, err = in.newPassword(in.value("new-key-password", "")); err != nil {
			return err
		}
	}
	keys, err := in.stdinKeys()
	if err != nil {
		return err
	}
	if locked, err := unlock(keys, old); err != nil {
		return err
	} else if locked > 0 {
		return fail(exitKeyProtected, "%d keys stay locked", locked)
	}
	if password != nil {
		for _, k := range keys {
			if err := k.ChangePassphrase(password, nil); err != nil {
				return err
			}
		}
	}
	return in.writeCerts(packet.ArmorPrivateKey, keys)
}

// withPasswords calls f with each password in turn until one opens the key.
func withPasswords(passwords [][]byte, f func(openpgp.PassphraseFunc) error) error {
	err := f(nil)
	for _, p := range passwords {
		if !errors.Is(err, onecrypto.ErrPassphrase) {
			break
		}
		err = f(func(*openpgp.Key) ([]byte, error) { return p, nil })
	}
	if errors.Is(err, onecrypto.ErrPassphrase) {
		return as(exitKeyProtected, err)
	}
	return err
}

func revokeKey(in *invocation) error {
	passwords, err := in.passwords("with-key-password")
	if err != nil {
		return err
	}
	keys, err := in.stdinKeys()
	if err != nil {
		return err
	}
	var out openpgp.Keyring
	for _, k := range keys {
		var revocation []byte
		if err := withPasswords(passwords, func(p openpgp.PassphraseFunc) (err error) {
			revocation, err = k.RevocationSignature(openpgp.RevocationReason{}, &openpgp.EditOptions{Passphrase: p})
			return err
		}); err != nil {
			return err
		}
		public, err := k.WithoutSecrets()
		if err != nil {
			return err
		}
		if err := public.AddRevocation(revocation); err != nil {
			return err
		}
		out = append(out, public)
	}
	return in.writeCerts(packet.ArmorPublicKey, out)
}

func extractCert(in *invocation) error {
	keys, err := in.stdinKeys()
	if err != nil {
		return err
	}
	for i, k := range keys {
		if keys[i], err = k.WithoutSecrets(); err != nil {
			return err
		}
	}
	return in.writeCerts(packet.ArmorPublicKey, keys)
}

func updateKey(in *invocation) error {
	passwords, err := in.passwords("with-key-password")
	if err != nil {
		return err
	}
	updates, err := in.certs(in.values["merge-certs"])
	if err != nil {
		return err
	}
	keys, err := in.stdinKeys()
	if err != nil {
		return err
	}
	for _, k := range keys {
		for _, u := range updates {
			if bytes.Equal(u.Fingerprint(), k.Fingerprint()) {
				if err := k.Merge(u); err != nil {
					return err
				}
			}
		}
		switch state := k.Primary.State(time.Time{}, nil); {
		case state.Revoked:
			return fail(exitPrimaryKeyBad, "the key is revoked")
		case state.LimitReached:
			return fail(exitPrimaryKeyBad, "the key could not be judged, a limit was reached: %s", state.Reason)
		}
		err := withPasswords(passwords, func(p openpgp.PassphraseFunc) error {
			return k.Refresh(&openpgp.EditOptions{Passphrase: p, NoNewSubkey: in.has("signing-only")})
		})
		if errors.Is(err, onecrypto.ErrPolicy) {
			return as(exitPrimaryKeyBad, err)
		}
		if err != nil {
			return err
		}
	}
	return in.writeCerts(packet.ArmorPrivateKey, keys)
}

func mergeCerts(in *invocation) error {
	if len(in.args) == 0 {
		return fail(exitMissingArgument, "merge-certs takes certificates")
	}
	updates, err := in.certs(in.args)
	if err != nil {
		return err
	}
	data, err := in.data()
	if err != nil {
		return err
	}
	certs, err := parseKeyring(data, false)
	if err != nil {
		return err
	}
	var out openpgp.Keyring
	at := map[string]int{}
	add := func(c *openpgp.Certificate, isNew bool) error {
		fp := string(c.Fingerprint())
		i, ok := at[fp]
		if !ok {
			if isNew {
				at[fp] = len(out)
				out = append(out, c)
			}
			return nil
		}
		merged, _, err := gnupg.Merge(out[i], c)
		if errors.Is(err, onecrypto.ErrLimit) {
			// What the merge could still take, revocations first of all, is
			// written out all the same.
			fmt.Fprintf(in.env.stderr, "sop: warning: %X: merged in part: %v\n", c.Fingerprint(), err)
			if merged == nil {
				return nil
			}
		} else if err != nil {
			return err
		}
		out[i] = merged
		return nil
	}
	for _, c := range certs {
		if err := add(c, true); err != nil {
			return err
		}
	}
	for _, c := range updates {
		if err := add(c, false); err != nil {
			return err
		}
	}
	return in.writeCerts(packet.ArmorPublicKey, out)
}

// withUserID returns the certificate with the user ID, adding one that nothing
// signs when it has none.
func withUserID(c *openpgp.Certificate, id string) (*openpgp.Certificate, error) {
	if slices.ContainsFunc(c.UserIDs, func(u *openpgp.UserID) bool { return u.Attribute == nil && u.ID == id }) {
		return c, nil
	}
	var b bytes.Buffer
	if _, err := c.WriteSecretTo(&b); err != nil {
		return nil, err
	}
	packets, err := packet.Parse(b.Bytes(), policy.Limits{})
	if err != nil {
		return nil, err
	}
	// User IDs stand before the subkeys (RFC 9580 10.1).
	i := slices.IndexFunc(packets, func(f *packet.Framed) bool { return f.Packet.Tag() == packet.TagPublicSubkey })
	if i < 0 {
		i = len(packets)
	}
	var data []byte
	for j := 0; j <= len(packets); j++ {
		if j == i {
			if data, err = packet.AppendPacket(data, &packet.UserID{ID: []byte(id)}); err != nil {
				return nil, err
			}
		}
		if j < len(packets) {
			if data, err = packet.Append(data, packets[j]); err != nil {
				return nil, err
			}
		}
	}
	ring, err := openpgp.ParseCertificates(data, policy.Limits{})
	if err != nil {
		return nil, err
	}
	return ring[0], nil
}

// stillLocked reports whether a secret key is still under a passphrase. A stub
// for a key held elsewhere is not.
func stillLocked(s *packet.SecretKey) bool {
	if s == nil || s.Protection.Usage == 0 {
		return false
	}
	return s.Protection.S2K == nil || s.Protection.S2K.Type != packet.S2KGNU
}

func certifyUserID(in *invocation) error {
	ids := in.values["userid"]
	if len(ids) == 0 || len(in.args) == 0 {
		return fail(exitMissingArgument, "certify-userid takes --userid and keys")
	}
	passwords, err := in.passwords("with-key-password")
	if err != nil {
		return err
	}
	keys, err := in.keys(in.args)
	if err != nil {
		return err
	}
	for _, k := range keys {
		switch state := k.Primary.State(time.Time{}, nil); {
		case state.LimitReached:
			return fail(exitKeyCannotCertify, "a key could not be judged, a limit was reached: %s", state.Reason)
		case !state.Valid:
			return fail(exitKeyCannotCertify, "a key is not valid")
		}
	}
	// The keys are opened before the certificates are read, so that a locked
	// key is what gets reported, whatever the certificates hold.
	if _, err := unlock(keys, passwords); err != nil {
		return err
	}
	for _, k := range keys {
		if stillLocked(k.Primary.Secret) {
			return fail(exitKeyProtected, "a certifying key stays locked")
		}
	}
	data, err := in.data()
	if err != nil {
		return err
	}
	certs, err := parseKeyring(data, false)
	if err != nil {
		return err
	}
	for i := range certs {
		for _, id := range ids {
			if !in.has("no-require-self-sig") {
				limited := false
				bound := slices.ContainsFunc(certs[i].UserIDs, func(u *openpgp.UserID) bool {
					if u.Attribute != nil || u.ID != id {
						return false
					}
					state := certs[i].UserIDState(u, time.Time{}, nil)
					limited = limited || state.LimitReached
					return state.Signature != nil
				})
				if !bound && limited {
					return fail(exitNoUserID, "a user ID could not be judged, a limit was reached")
				}
				if !bound {
					return fail(exitNoUserID, "a certificate does not certify the user ID itself")
				}
			} else if certs[i], err = withUserID(certs[i], id); err != nil {
				return err
			}
			for _, k := range keys {
				err := k.Certify(certs[i], id, nil)
				if errors.Is(err, onecrypto.ErrPolicy) {
					return as(exitKeyCannotCertify, err)
				}
				if err != nil {
					return err
				}
			}
		}
	}
	return in.writeCerts(packet.ArmorPublicKey, certs)
}

func validateUserID(in *invocation) error {
	if len(in.args) < 2 {
		return fail(exitMissingArgument, "validate-userid takes a user ID and certificates")
	}
	at, err := in.date("validate-at", time.Now(), false)
	if err != nil {
		return err
	}
	authorities, err := in.certs(in.args[1:])
	if err != nil {
		return err
	}
	data, err := in.data()
	if err != nil {
		return err
	}
	certs, err := parseKeyring(data, false)
	if err != nil {
		return err
	}
	for _, c := range certs {
		r, err := gnupg.CheckUserID(c, in.args[0], authorities, &gnupg.UserIDOptions{AddressOnly: in.has("addr-spec-only"), Time: at})
		if err != nil {
			return err
		}
		if !r.Certified {
			return fail(exitNoUserID, "no authority certifies the user ID of %X", c.Fingerprint())
		}
	}
	return nil
}
