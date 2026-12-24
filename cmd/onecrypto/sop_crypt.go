package main

// Encryption and decryption (draft 5.4.3 and 5.4.4).

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/packet"
)

func init() {
	subcommands["encrypt"] = subcommand{run: encrypt, options: map[string]option{
		"no-armor": flag, "as": single, "for": single, "profile": single, "session-key-out": single,
		"with-password": repeated, "sign-with": repeated, "with-key-password": repeated}}
	subcommands["decrypt"] = subcommand{run: decrypt, options: map[string]option{
		"session-key-out": single, "with-session-key": repeated, "with-password": repeated,
		"with-key-password": repeated, "verifications-out": single, "verify-with": repeated,
		"verify-not-before": single, "verify-not-after": single}}
}

// sessionKeyText is the form of a SESSIONKEY (draft 7.7).
func sessionKeyText(k openpgp.SessionKey) []byte {
	return fmt.Appendf(nil, "%d:%X\n", k.Cipher, k.Key)
}

func encrypt(in *invocation) error {
	if len(in.args) == 0 && !in.has("with-password") {
		return fail(exitMissingArgument, "encrypt takes certificates or --with-password")
	}
	profile, err := in.profile("default")
	if err != nil {
		return err
	}
	mode := in.value("as", "binary")
	if mode != "binary" && mode != "text" {
		return fail(exitUnsupportedOption, "--as=%s", mode)
	}
	// Choosing keys by their storage or communications flag is not offered.
	if v := in.value("for", "any"); v != "any" {
		return fail(exitUnsupportedOption, "--for=%s", v)
	}
	opts := &openpgp.EncryptOptions{Armor: !in.has("no-armor")}
	opts.Sign.Text = mode == "text"
	if profile == "rfc9580" {
		opts.Format = openpgp.FormatSEIPD2
	}
	for _, name := range in.values["with-password"] {
		p, err := in.newPassword(name)
		if err != nil {
			return err
		}
		opts.Passwords = append(opts.Passwords, p)
	}
	out := in.value("session-key-out", "")
	var session []byte
	if in.has("session-key-out") {
		if err := in.checkOutput(out); err != nil {
			return err
		}
		opts.OnSessionKey = func(k openpgp.SessionKey) { session = sessionKeyText(k) }
	}
	if in.has("sign-with") {
		if opts.Signers, err = in.signers(in.values["sign-with"]); err != nil {
			return err
		}
	}
	recipients, err := in.certs(in.args)
	if err != nil {
		return err
	}
	for _, c := range recipients {
		if len(c.EncryptionKeys(time.Now(), nil)) == 0 {
			// Encrypting to it alone tells a limit from a lack of keys.
			err := openpgp.Encrypt(io.Discard, bytes.NewReader(nil), []*openpgp.Certificate{c}, nil)
			if errors.Is(err, onecrypto.ErrLimit) {
				return fail(exitCertCannotEncrypt, "%X could not be judged, a limit was reached", c.Fingerprint())
			}
			return fail(exitCertCannotEncrypt, "%X has no key to encrypt to", c.Fingerprint())
		}
	}
	var data io.Reader = in.env.stdin
	if mode == "text" {
		b, err := in.text()
		if err != nil {
			return err
		}
		data = bytes.NewReader(b)
	}
	err = openpgp.Encrypt(in.env.stdout, data, recipients, opts)
	switch {
	case errors.Is(err, onecrypto.ErrUnsupported):
		return as(exitUnsupportedAlgorithm, err)
	case errors.Is(err, onecrypto.ErrPassphrase):
		return as(exitKeyProtected, err)
	case errors.Is(err, onecrypto.ErrPolicy):
		return as(exitCertCannotEncrypt, err)
	case err != nil:
		return err
	}
	if in.has("session-key-out") {
		return in.output(out, session)
	}
	return nil
}

func parseSessionKey(b []byte) (*openpgp.SessionKey, error) {
	cipher, key, ok := strings.Cut(strings.TrimSpace(string(b)), ":")
	n, err := strconv.ParseUint(cipher, 10, 8)
	k, hexErr := hex.DecodeString(key)
	if !ok || err != nil || hexErr != nil {
		return nil, fail(exitBadData, "not a session key")
	}
	return &openpgp.SessionKey{Cipher: packet.CipherAlgorithm(n), Key: k}, nil
}

func decrypt(in *invocation) error {
	if len(in.args) == 0 && !in.has("with-password") && !in.has("with-session-key") {
		return fail(exitMissingArgument, "decrypt takes keys, --with-password or --with-session-key")
	}
	if in.has("verifications-out") != in.has("verify-with") {
		return fail(exitIncompleteVerification, "--verify-with and --verifications-out go together")
	}
	if !in.has("verify-with") && (in.has("verify-not-before") || in.has("verify-not-after")) {
		return fail(exitIncompleteVerification, "a time range without --verify-with")
	}
	for _, name := range []string{"session-key-out", "verifications-out"} {
		if in.has(name) {
			if err := in.checkOutput(in.value(name, "")); err != nil {
				return err
			}
		}
	}
	w, err := in.window("verify-")
	if err != nil {
		return err
	}
	opts := &openpgp.DecryptOptions{ExportSessionKey: in.has("session-key-out")}
	if opts.Passwords, err = in.passwords("with-password"); err != nil {
		return err
	}
	keyPasswords, err := in.passwords("with-key-password")
	if err != nil {
		return err
	}
	var sessions []*openpgp.SessionKey
	for _, name := range in.values["with-session-key"] {
		b, err := in.input(name)
		if err != nil {
			return err
		}
		k, err := parseSessionKey(b)
		if err != nil {
			return err
		}
		sessions = append(sessions, k)
	}
	keys, err := in.keys(in.args)
	if err != nil {
		return err
	}
	locked, err := unlock(keys, keyPasswords)
	if err != nil {
		return err
	}
	var sources []source
	if in.has("verify-with") {
		var certs openpgp.Keyring
		if sources, certs, err = in.sources(in.values["verify-with"]); err != nil {
			return err
		}
		opts.Verify = &openpgp.VerifyOptions{Signers: certs}
	}
	message, err := in.data()
	if err != nil {
		return err
	}
	if len(sessions) == 0 {
		sessions = []*openpgp.SessionKey{nil}
	}
	var plain bytes.Buffer
	var res *openpgp.DecryptResult
	for _, k := range sessions {
		opts.SessionKey = k
		plain.Reset()
		// A result beside an error is the judgement of the signatures: the
		// data was decrypted and its integrity checked.
		if res, err = openpgp.Decrypt(&limitedBuffer{&plain}, bytes.NewReader(message), keys, opts); res != nil {
			break
		}
	}
	if res == nil {
		if locked > 0 {
			return fail(exitKeyProtected, "%d keys are locked: %v", locked, err)
		}
		return as(exitCannotDecrypt, err)
	}
	if in.has("session-key-out") {
		if err := in.output(in.value("session-key-out", ""), sessionKeyText(*res.SessionKey)); err != nil {
			return err
		}
	}
	if in.has("verifications-out") {
		if err := in.output(in.value("verifications-out", ""), verifications(res.Signatures, w, sources)); err != nil {
			return err
		}
	}
	_, err = in.env.stdout.Write(plain.Bytes())
	return err
}
