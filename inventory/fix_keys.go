package inventory

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/internal/pemutil"
	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/sshkey"
)

func (f *fixer) reencrypt(data []byte) error {
	if a := armorOf(data); a != nil {
		if a.Type != "PGP MESSAGE" || !binaryPGP(a.Data) {
			return refuse(UnsupportedInput, "not an encrypted message")
		}
		if err := soleArmor(data); err != nil {
			return err
		}
		return f.reencryptPGP(a.Data, true)
	}
	if binaryPGP(data) {
		return f.reencryptPGP(data, false)
	}
	return f.reencryptCMS(data)
}

func (f *fixer) reencryptCMS(data []byte) error {
	var label string
	msg := data
	// The whole of the file is the message: what surrounded a block would be
	// neither judged nor kept.
	if pemutil.Text(data) != nil {
		b, err := pemutil.Sole(data)
		if err != nil {
			return &FixError{UnsupportedInput, err}
		}
		if b.Type != "CMS" && b.Type != "PKCS7" {
			return refuse(UnsupportedInput, "not an encrypted message")
		}
		label, msg = b.Type, b.Bytes
	}
	ci, err := cms.ParseContentInfo(msg, f.q.Limits)
	if err != nil {
		return &FixError{UnsupportedInput, err}
	}
	o := &cms.EncryptOptions{Policy: f.policy}
	// The new message is of the same kind, with AES-256.
	if ci.ContentType.Equal(oidAuthEnveloped) {
		ed, err := cms.ParseAuthEnvelopedData(msg, f.q.Limits)
		if err != nil {
			return &FixError{UnsupportedInput, err}
		}
		o.Cipher, o.ContentType = policy.AES256GCM, ed.ContentType
	} else {
		ed, err := cms.ParseEnvelopedData(msg, f.q.Limits)
		if err != nil {
			return &FixError{UnsupportedInput, err}
		}
		o.Cipher, o.ContentType = policy.AES256CBC, ed.ContentType
		f.say("the content is in CBC mode, which carries no check: nothing shows whether the old message was altered")
	}
	if len(f.q.Recipients) == 0 {
		return refuse(MissingInput, "no new recipient named")
	}
	if f.q.Key == "" || f.q.KeyCertificate == "" {
		return refuse(MissingInput, "opening the message takes a key and its certificate")
	}
	var recipients []cms.Recipient
	safe, classical := false, false
	for _, name := range f.q.Recipients {
		raw, err := f.read(name)
		if err != nil {
			return err
		}
		raw = derOf(raw, "CERTIFICATE")
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return &FixError{UnsupportedInput, err}
		}
		lossless, err := pkix.ParseCertificate(raw, nil)
		if err != nil {
			return &FixError{UnsupportedInput, err}
		}
		switch policy.Classify(keyUse(lossless.PublicKey).AlgorithmInfo) {
		case policy.PostQuantum, policy.Hybrid:
			safe = true
		default:
			classical = true
		}
		recipients = append(recipients, cms.Recipient{Certificate: cert})
	}
	if !safe {
		return refuse(UnsupportedTarget, "no recipient has a post-quantum key, so the new message would be no safer")
	}
	raw, err := f.read(f.q.KeyCertificate)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(derOf(raw, "CERTIFICATE"))
	if err != nil {
		return &FixError{UnsupportedInput, err}
	}
	if raw, err = f.read(f.q.Key); err != nil {
		return err
	}
	key, _, err := f.privateKey(raw)
	if err != nil {
		return err
	}
	// Nothing is returned unless the message's own check passes.
	plain, _, err := cms.DecryptBytes(msg, []cms.RecipientKey{{Certificate: cert, Key: key}},
		&cms.DecryptOptions{AllowLegacyCiphers: true, AllowUnauthenticated: true, Time: f.q.Time, Policy: f.policy})
	if err != nil {
		return failed(IntegrityFailure, err)
	}
	defer clear(plain)
	out, err := cms.EncryptBytes(plain, recipients, o)
	if err != nil {
		return failed(UnsupportedTarget, err)
	}
	if label != "" {
		out = pem.EncodeToMemory(&pem.Block{Type: label, Bytes: out})
	}
	if classical {
		f.say("a recipient without a post-quantum key can still open the message: it stays exposed through that key")
	}
	f.say("encrypted to the new recipients only; attributes outside the content are not carried over")
	f.add(sameSuffix, out, false)
	return nil
}

// capped is a buffer that refuses to grow past a fix's input bound. The
// buffer is not embedded, so that nothing fills it around Write.
type capped struct{ b bytes.Buffer }

func (c *capped) Write(p []byte) (int, error) {
	if c.b.Len()+len(p) > maxInput {
		return 0, errors.New("the message is too large to fix")
	}
	return c.b.Write(p)
}

func (f *fixer) reencryptPGP(data []byte, armored bool) error {
	if len(f.q.Recipients) == 0 {
		return refuse(MissingInput, "no new recipient named")
	}
	if f.q.Key == "" {
		return refuse(MissingInput, "no key to open the message with")
	}
	if f.q.Target != "" {
		return refuse(UnsupportedTarget, "the recipients of an OpenPGP message decide its algorithms, not a target")
	}
	keys, err := f.keyring(f.q.Key)
	if err != nil {
		return err
	}
	var to openpgp.Keyring
	for _, name := range f.q.Recipients {
		ring, err := f.keyring(name)
		if err != nil {
			return err
		}
		to = append(to, ring...)
	}
	var plain capped
	defer func() { clear(plain.b.Bytes()) }()
	result, err := openpgp.Decrypt(&plain, bytes.NewReader(data), keys,
		&openpgp.DecryptOptions{Passphrase: f.passphraseFunc(), Policy: f.policy})
	if err != nil {
		return failed(IntegrityFailure, err)
	}
	// Only the content can be encrypted again, so a signature would be lost.
	if len(result.Signatures) > 0 {
		return refuse(UnsupportedInput, "the message is signed, and re-encrypting it would drop the signature")
	}
	var out bytes.Buffer
	err = openpgp.Encrypt(&out, bytes.NewReader(plain.b.Bytes()), to, &openpgp.EncryptOptions{Armor: armored, Time: f.q.Time,
		Policy: f.policy, Sign: openpgp.SignOptions{FileName: result.FileName, ModTime: result.ModTime, Text: result.Format != 'b'}})
	if err != nil {
		return failed(UnsupportedTarget, err)
	}
	// Judged by what was written: the library picks each recipient's key.
	safe, classical, err := pgpRecipientKinds(out.Bytes(), armored)
	if err != nil {
		return &FixError{UnsupportedTarget, err}
	}
	if !safe {
		return refuse(UnsupportedTarget, "no recipient has a post-quantum encryption key, so the new message would be no safer")
	}
	if classical {
		f.say("a recipient without a post-quantum key can still open the message: it stays exposed through that key")
	}
	f.add(sameSuffix, out.Bytes(), false)
	return nil
}

// pgpRecipientKinds says whether a message is encrypted to at least one
// post-quantum key, and whether to at least one that is not.
func pgpRecipientKinds(message []byte, armored bool) (safe, classical bool, err error) {
	var in io.Reader = bytes.NewReader(message)
	if armored {
		if in, err = packet.NewArmorReader(in, nil); err != nil {
			return false, false, err
		}
	}
	r := packet.NewReader(in)
	for {
		h, body, err := r.Next()
		if err != nil {
			return false, false, err
		}
		if h.Tag != packet.TagPublicKeySessionKey {
			// The session keys come first (RFC 9580 10.3).
			return safe, classical, nil
		}
		// RFC 9580 5.1: the algorithm follows the key ID in version 3, and the
		// counted key version and fingerprint in version 6.
		b, err := io.ReadAll(io.LimitReader(body, 64<<10))
		if err != nil {
			return false, false, err
		}
		at := 9
		if len(b) > 1 && b[0] == 6 {
			at = 2 + int(b[1])
		}
		if len(b) <= at {
			return false, false, errors.New("a session key packet is too short")
		}
		switch policy.Classify(pgpAlgorithm(packet.PublicKeyAlgorithm(b[at]), kex).AlgorithmInfo) {
		case policy.PostQuantum, policy.Hybrid:
			safe = true
		default:
			classical = true
		}
	}
}

// soleKey refuses a text file that is not one PEM block with only white space
// around it. What a fix writes takes the place of the whole file, so anything
// else in it, another block or other text, would be lost. The EC PARAMETERS that
// OpenSSL writes ahead of an EC PRIVATE KEY only name its curve, and may stay.
func soleKey(data []byte) error {
	if pemutil.Text(data) == nil {
		return nil
	}
	s := bytes.TrimSpace(data)
	begin := []byte("-----BEGIN ")
	if bytes.HasPrefix(s, []byte("-----BEGIN EC PARAMETERS-----")) && bytes.Count(s, begin) == 2 {
		if b, rest := pem.Decode(s); b != nil && b.Type == "EC PARAMETERS" && len(b.Headers) == 0 &&
			bytes.HasPrefix(bytes.TrimSpace(rest), []byte("-----BEGIN EC PRIVATE KEY-----")) {
			s = bytes.TrimSpace(rest)
		}
	}
	// With one BEGIN line the decoder cannot skip a damaged block for another.
	if bytes.HasPrefix(s, begin) && bytes.Count(s, begin) == 1 {
		if b, rest := pem.Decode(s); b != nil && len(bytes.TrimSpace(rest)) == 0 {
			return nil
		}
	}
	return refuse(UnsupportedInput, "the key is not alone in the file: what surrounds it would be lost")
}

// rotate moves a key to a new algorithm. For SSH keys, OpenSSH has no
// post-quantum host or user key type, so Ed25519 is as far as one can go.
// OpenPGP keys go to the post-quantum types, see rotatePGP.
func (f *fixer) rotate(data []byte) error {
	if a := armorOf(data); a != nil || binaryPGP(data) {
		return f.rotatePGP(data)
	}
	if err := soleKey(data); err != nil {
		return err
	}
	if f.q.Target != "" && f.q.Target != "ed25519" {
		return refuse(UnsupportedTarget, "OpenSSH has no post-quantum key type: ed25519 is the only target")
	}
	_, protected, err := f.privateKey(data)
	if err != nil {
		return err
	}
	comment := ""
	if b, _ := pemutil.Decode(data); b != nil && b.Type == "OPENSSH PRIVATE KEY" {
		old, err := sshkey.ParsePrivateKey(data, f.q.Password, policy.Limits{})
		if err != nil {
			return &FixError{UnsupportedInput, err}
		}
		comment = old.Comment
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return &FixError{UnsupportedTarget, err}
	}
	if err := f.policy.Check(policy.Ed25519, policy.UseSign, f.q.Time).Err(); err != nil {
		return &FixError{UnsupportedTarget, err}
	}
	passphrase, err := f.passphrase(protected)
	if err != nil {
		return err
	}
	private, err := sshkey.MarshalPrivateKey(key, comment, passphrase, nil)
	if err != nil {
		return failed(UnsupportedTarget, err)
	}
	public, err := sshkey.NewPublicKey(key.Public())
	if err != nil {
		return failed(UnsupportedTarget, err)
	}
	public.Comment = comment
	line := public.MarshalAuthorizedKey()
	if !bytes.HasSuffix(line, []byte("\n")) {
		line = append(line, '\n')
	}
	f.say("new Ed25519 key; OpenSSH has no post-quantum key type")
	f.add("", private, true)
	f.add(".pub", line, false)
	return nil
}
