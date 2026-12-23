package inventory

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"strings"

	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/packet"
)

// The first lines of the two parts of a cleartext signed message (RFC 9580 7).
const (
	clearMessage   = "-----BEGIN PGP SIGNED MESSAGE-----"
	clearSignature = "-----BEGIN PGP SIGNATURE-----"
)

// cleartext returns a file that begins as a cleartext signed message, without
// a byte order mark or white space before it, and nil for any other.
func cleartext(data []byte) []byte {
	data = bytes.TrimLeft(bytes.TrimPrefix(data, []byte("\ufeff")), " \t\r\n")
	if !bytes.HasPrefix(data, []byte(clearMessage)) {
		return nil
	}
	return data
}

// clearParts splits a message that openpgp has read into the names of its Hash
// headers, its text as it stands in the file, and its signature block.
func clearParts(message []byte) (hashes []string, text, block []byte) {
	at, start := 0, -1
	for line := range bytes.Lines(message) {
		trimmed := string(bytes.TrimRight(line, " \t\r\n"))
		switch {
		case start >= 0:
			if trimmed == clearSignature {
				return hashes, message[start:at], message[at:]
			}
		case trimmed == "":
			start = at + len(line)
		default:
			if names, ok := strings.CutPrefix(trimmed, "Hash: "); ok {
				for name := range strings.SplitSeq(names, ",") {
					hashes = append(hashes, strings.TrimSpace(name))
				}
			}
		}
		at += len(line)
	}
	return nil, nil, nil
}

// resignCleartext signs a cleartext signed message again. The text stays in the
// file octet for octet, dash-escaping, white space and line ends included: only
// the Hash header and the signature block are written anew.
func (f *fixer) resignCleartext(message []byte) error {
	if f.q.Content != "" {
		return refuse(UnsupportedInput, "a cleartext signed message carries its own text: name no content")
	}
	if f.q.SignerKey == "" {
		return refuse(MissingInput, "a new OpenPGP signature needs a signer key")
	}
	if f.q.Target != "" {
		return refuse(UnsupportedTarget, "an OpenPGP signature is made by the signer key named, not by a target")
	}
	// This refuses anything but one message, whatever force says.
	signed, _, err := openpgp.SplitCleartext(bytes.NewReader(message), f.q.Limits)
	if err != nil {
		return &FixError{UnsupportedInput, err}
	}
	hashes, text, block := clearParts(message)
	old, err := packet.DecodeArmor(block, &packet.ArmorOptions{Strict: true})
	if err != nil {
		return &FixError{UnsupportedInput, err}
	}
	trusted, err := f.pgpTrusted()
	if err != nil {
		return err
	}
	// Every signature, not just one of them.
	result, err := openpgp.VerifyCleartext(io.Discard, bytes.NewReader(message),
		&openpgp.VerifyOptions{Signers: trusted, AllSignatures: true, Time: f.q.Time, Policy: f.policy})
	if err := f.original(err); err != nil {
		return err
	}
	f.pgpSigners(result)
	signer, err := f.pgpSigner()
	if err != nil {
		return err
	}
	// The signed lines end in line breaks here, so that an empty last line
	// stays one.
	var made bytes.Buffer
	err = openpgp.SignCleartext(&made, io.MultiReader(bytes.NewReader(signed), strings.NewReader("\n")),
		[]openpgp.Signer{{Certificate: signer}},
		&openpgp.SignOptions{Time: f.q.Time, Policy: f.policy, Passphrase: f.passphraseFunc()})
	if err != nil {
		return failed(WrongKey, err)
	}
	newHashes, _, newBlock := clearParts(made.Bytes())
	added, err := packet.DecodeArmor(newBlock, nil)
	if err != nil {
		return failed(UnsupportedTarget, err)
	}
	packets := added.Data
	if f.q.Replace {
		f.say("the old signatures are removed")
	} else {
		packets = append(slices.Clone(old.Data), packets...)
		for _, name := range hashes {
			if !slices.Contains(newHashes, name) {
				newHashes = append(newHashes, name)
			}
		}
		f.say("kept the old signatures")
	}
	var armored bytes.Buffer
	w, err := packet.NewArmorWriter(&armored, packet.ArmorSignature, nil)
	if err == nil {
		_, err = w.Write(packets)
		err = errors.Join(err, w.Close())
	}
	if err != nil {
		return failed(UnsupportedTarget, err)
	}
	// The new lines end as the first line of the file does.
	eol := "\n"
	if first, _, _ := bytes.Cut(message, []byte("\n")); bytes.HasSuffix(first, []byte("\r")) {
		eol = "\r\n"
	}
	head := clearMessage + eol
	if len(newHashes) > 0 {
		head += "Hash: " + strings.Join(newHashes, ",") + eol
	}
	out := slices.Concat([]byte(head+eol), text, bytes.ReplaceAll(armored.Bytes(), []byte("\n"), []byte(eol)))
	// What is written must read back with the same text. A kept signature
	// that does not verify, which only force lets through, would spoil it.
	var read bytes.Buffer
	if _, err := openpgp.VerifyCleartext(&read, bytes.NewReader(out), &openpgp.VerifyOptions{
		Signers: append(openpgp.Keyring{signer}, trusted...), Time: f.q.Time, Policy: f.policy,
	}); err != nil || !bytes.Equal(read.Bytes(), signed) {
		return refuse(UnsupportedInput, "the new message would not verify with its text unchanged; an old signature that does not verify cannot be kept")
	}
	f.add(sameSuffix, out, false)
	return nil
}
