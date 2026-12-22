package main

// Signing and verification (draft 5.4.1, 5.4.2 and 5.4.5 to 5.4.7).

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

func init() {
	subcommands["sign"] = subcommand{run: sign, options: map[string]option{
		"no-armor": flag, "micalg-out": single, "with-key-password": repeated, "as": single}}
	subcommands["inline-sign"] = subcommand{run: inlineSign, options: map[string]option{
		"no-armor": flag, "with-key-password": repeated, "as": single}}
	subcommands["inline-detach"] = subcommand{run: inlineDetach, options: map[string]option{
		"no-armor": flag, "signatures-out": single}}
	window := map[string]option{"not-before": single, "not-after": single}
	subcommands["verify"] = subcommand{verification: true, run: verify, options: window}
	subcommands["inline-verify"] = subcommand{verification: true, run: inlineVerify, options: map[string]option{
		"not-before": single, "not-after": single, "verifications-out": single}}
}

// canonical reports whether data is 7-bit text with CR LF line ends and no
// white space before them (RFC 3156 3).
func canonical(data []byte) bool {
	for i, c := range data {
		switch {
		case c >= 0x80:
			return false
		case c == '\n' && (i == 0 || data[i-1] != '\r'):
			return false
		case c == '\r' && (i+1 == len(data) || data[i+1] != '\n'):
			return false
		case c == '\r' && i > 0 && (data[i-1] == ' ' || data[i-1] == '\t'):
			return false
		}
	}
	return len(data) == 0 || data[len(data)-1] != ' ' && data[len(data)-1] != '\t'
}

// text reads standard input, which has to be UTF-8.
func (in *invocation) text() ([]byte, error) {
	data, err := in.data()
	if err == nil && !utf8.Valid(data) {
		err = fail(exitExpectedText, "the data is not UTF-8 text")
	}
	return data, err
}

// signers reads KEYS and unlocks them: one signer for each key.
func (in *invocation) signers(names []string) ([]openpgp.Signer, error) {
	passwords, err := in.passwords("with-key-password")
	if err != nil {
		return nil, err
	}
	keys, err := in.keys(names)
	if err != nil {
		return nil, err
	}
	if _, err := unlock(keys, passwords); err != nil {
		return nil, err
	}
	var out []openpgp.Signer
	for _, k := range keys {
		key, err := k.SigningKey(time.Now(), nil)
		if err != nil {
			return nil, fail(exitKeyCannotSign, "%v", err)
		}
		if key.Secret != nil && key.Secret.Protection.Usage != 0 {
			return nil, fail(exitKeyProtected, "the signing key is locked")
		}
		out = append(out, openpgp.Signer{Certificate: k, Key: key})
	}
	return out, nil
}

func signError(err error) error {
	switch {
	case errors.Is(err, onecrypto.ErrPassphrase):
		return as(exitKeyProtected, err)
	case errors.Is(err, onecrypto.ErrPolicy), errors.Is(err, onecrypto.ErrWrongKey):
		return as(exitKeyCannotSign, err)
	}
	return err
}

func sign(in *invocation) error {
	if len(in.args) == 0 {
		return fail(exitMissingArgument, "sign takes keys")
	}
	mode := in.value("as", "binary")
	if mode != "binary" && mode != "text" {
		return fail(exitUnsupportedOption, "--as=%s", mode)
	}
	micalg := in.value("micalg-out", "")
	if in.has("micalg-out") {
		if err := in.checkOutput(micalg); err != nil {
			return err
		}
	}
	signers, err := in.signers(in.args)
	if err != nil {
		return err
	}
	opts := &openpgp.SignOptions{Armor: !in.has("no-armor"), Text: mode == "text"}
	var data io.Reader = in.env.stdin
	if mode == "text" || in.has("micalg-out") {
		b, err := in.text()
		if err != nil {
			return err
		}
		if in.has("micalg-out") && !canonical(b) {
			return fail(exitExpectedText, "the data is not in canonical text form")
		}
		data = bytes.NewReader(b)
	}
	var signature bytes.Buffer
	if err := openpgp.SignDetached(&signature, data, signers, opts); err != nil {
		return signError(err)
	}
	if in.has("micalg-out") {
		// Signatures that differ in digest give an empty string (draft 5.4.1).
		name, err := openpgp.MICAlg(opts, signers...)
		if err != nil {
			name = ""
		}
		if err := in.output(micalg, []byte(name)); err != nil {
			return err
		}
	}
	_, err = in.env.stdout.Write(signature.Bytes())
	return err
}

func inlineSign(in *invocation) error {
	if len(in.args) == 0 {
		return fail(exitMissingArgument, "inline-sign takes keys")
	}
	mode := in.value("as", "binary")
	switch {
	case mode != "binary" && mode != "text" && mode != "clearsigned":
		return fail(exitUnsupportedOption, "--as=%s", mode)
	case mode == "clearsigned" && in.has("no-armor"):
		return fail(exitIncompatibleOptions, "a cleartext signed message is text")
	}
	signers, err := in.signers(in.args)
	if err != nil {
		return err
	}
	var data io.Reader = in.env.stdin
	if mode != "binary" {
		b, err := in.text()
		if err != nil {
			return err
		}
		data = bytes.NewReader(b)
	}
	opts := &openpgp.SignOptions{Armor: !in.has("no-armor"), Text: mode == "text"}
	if mode == "clearsigned" {
		return signError(openpgp.SignCleartext(in.env.stdout, data, signers, opts))
	}
	return signError(openpgp.Sign(in.env.stdout, data, signers, opts))
}

// source is one CERTS argument, to say which could have signed.
type source struct {
	name  string
	certs openpgp.Keyring
}

func (in *invocation) sources(names []string) ([]source, openpgp.Keyring, error) {
	var out []source
	var all openpgp.Keyring
	for _, name := range names {
		ring, err := in.certs([]string{name})
		if err != nil {
			return nil, nil, err
		}
		out, all = append(out, source{name, ring}), append(all, ring...)
	}
	return out, all, nil
}

// window is the range of signature times accepted.
type window struct{ from, to time.Time }

func (in *invocation) window(prefix string) (w window, err error) {
	if w.from, err = in.date(prefix+"not-before", time.Time{}, true); err != nil {
		return w, err
	}
	w.to, err = in.date(prefix+"not-after", time.Now(), true)
	return w, err
}

// verifications lists the valid signatures of the window, a line each (draft
// 7.10).
func verifications(signatures []*openpgp.Signature, w window, sources []source) []byte {
	var b bytes.Buffer
	for _, s := range signatures {
		if s.Status != openpgp.StatusValid || !w.from.IsZero() && s.Created.Before(w.from) || !w.to.IsZero() && s.Created.After(w.to) {
			continue
		}
		mode := "binary"
		if s.Packet.Type == packet.SigText {
			mode = "text"
		}
		var names []string
		for _, src := range sources {
			for _, c := range src.certs {
				if bytes.Equal(c.Fingerprint(), s.Signer.Fingerprint()) {
					names = append(names, src.name)
					break
				}
			}
		}
		extra, _ := json.Marshal(map[string][]string{"signers": names})
		fmt.Fprintf(&b, "%s %X %X mode:%s %s\n", s.Created.UTC().Format("2006-01-02T15:04:05Z"),
			s.Key.Fingerprint(), s.Signer.Fingerprint(), mode, extra)
	}
	return b.Bytes()
}

func verify(in *invocation) error {
	if len(in.args) < 2 {
		return fail(exitMissingArgument, "verify takes signatures and certificates")
	}
	w, err := in.window("")
	if err != nil {
		return err
	}
	signatures, err := in.input(in.args[0])
	if err != nil {
		return err
	}
	sources, certs, err := in.sources(in.args[1:])
	if err != nil {
		return err
	}
	res, err := openpgp.VerifyDetached(bytes.NewReader(signatures), in.env.stdin, &openpgp.VerifyOptions{Certificates: certs})
	if res == nil {
		return as(exitBadData, err)
	}
	lines := verifications(res.Signatures, w, sources)
	if len(lines) == 0 {
		return fail(exitNoSignature, "no acceptable signature")
	}
	_, err = in.env.stdout.Write(lines)
	return err
}

func cleartext(data []byte) bool {
	return strings.HasPrefix(string(bytes.TrimLeft(data[:min(len(data), 4096)], " \t\r\n")), "-----BEGIN PGP SIGNED MESSAGE-----")
}

// readInline reads an inline or cleartext signed message on standard input. A
// nil error leaves the judgement of each signature in the result.
func (in *invocation) readInline(opts *openpgp.VerifyOptions) ([]byte, *openpgp.Result, error) {
	data, err := in.data()
	if err != nil {
		return nil, nil, err
	}
	var content bytes.Buffer
	var res *openpgp.Result
	if cleartext(data) {
		// The text is wanted whatever the signatures turn out to be, so it
		// is taken apart here as well as verified.
		text, _, err := openpgp.SplitCleartext(bytes.NewReader(data), policy.Limits{})
		if err != nil {
			return nil, nil, as(exitBadData, err)
		}
		content.Write(text)
		res, err = openpgp.VerifyCleartext(io.Discard, bytes.NewReader(data), opts)
		if res == nil {
			return nil, nil, as(exitBadData, err)
		}
		return content.Bytes(), res, nil
	}
	res, err = openpgp.Verify(&limitedBuffer{&content}, bytes.NewReader(data), opts)
	if res == nil {
		return nil, nil, as(exitBadData, err)
	}
	return content.Bytes(), res, nil
}

// limitedBuffer stops what decompression would grow without end.
type limitedBuffer struct{ b *bytes.Buffer }

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.b.Len()+len(p) > maxHeld {
		return 0, fail(exitFailure, "content larger than %d octets", maxHeld)
	}
	return l.b.Write(p)
}

func inlineVerify(in *invocation) error {
	if len(in.args) == 0 {
		return fail(exitMissingArgument, "inline-verify takes certificates")
	}
	w, err := in.window("")
	if err != nil {
		return err
	}
	out := in.value("verifications-out", "")
	if in.has("verifications-out") {
		if err := in.checkOutput(out); err != nil {
			return err
		}
	}
	sources, certs, err := in.sources(in.args)
	if err != nil {
		return err
	}
	content, res, err := in.readInline(&openpgp.VerifyOptions{Certificates: certs})
	if err != nil {
		return err
	}
	lines := verifications(res.Signatures, w, sources)
	if len(lines) == 0 {
		return fail(exitNoSignature, "no acceptable signature")
	}
	if in.has("verifications-out") {
		if err := in.output(out, lines); err != nil {
			return err
		}
	}
	_, err = in.env.stdout.Write(content)
	return err
}

func inlineDetach(in *invocation) error {
	if !in.has("signatures-out") || len(in.args) != 0 {
		return fail(exitMissingArgument, "inline-detach takes --signatures-out and nothing else")
	}
	out := in.value("signatures-out", "")
	if err := in.checkOutput(out); err != nil {
		return err
	}
	// Nothing is verified: without certificates every signature is unknown.
	content, res, err := in.readInline(&openpgp.VerifyOptions{})
	if err != nil {
		return err
	}
	var signatures []byte
	legacy := false
	for _, s := range res.Signatures {
		if signatures, err = packet.AppendPacket(signatures, s.Packet); err != nil {
			return err
		}
		legacy = legacy || s.Packet.Version < 6
	}
	var b bytes.Buffer
	if err := in.write(&b, packet.ArmorSignature, legacy, signatures); err != nil {
		return err
	}
	if err := in.output(out, b.Bytes()); err != nil {
		return err
	}
	_, err = in.env.stdout.Write(content)
	return err
}
