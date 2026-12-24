package openpgp

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"crypto/rand"
	"fmt"
	"io"
	"slices"
	"time"

	"recursiveai.org/go/onecrypto/internal/msgsign"
	"recursiveai.org/go/onecrypto/internal/stdpolicy"
	"recursiveai.org/go/onecrypto/openpgp/packet"
)

// Encrypt writes src to dst, encrypted to the recipients in to and in
// opts.Hidden and to the passwords of opts. Each certificate receives it on
// its newest usable encryption key.
//
// The data is written in version 2 form (RFC 9580 AEAD) when every recipient
// advertises that it reads it, and in version 1 form (with a Modification
// Detection Code) otherwise; see EncryptOptions.Format. Data without integrity
// protection and 64-bit block ciphers are never written.
//
// Signatures inside are verified before they are written. When Encrypt returns
// an error, what was written to dst is not a whole message and must be thrown
// away.
func Encrypt(dst io.Writer, src io.Reader, to Keyring, opts *EncryptOptions) error {
	o := encryptOptions(opts)
	if len(to)+len(o.Hidden)+len(o.Passwords) == 0 {
		return malformed("call: no recipient and no password")
	}
	if len(to)+len(o.Hidden) > maxRecipients || len(o.Passwords) > maxPasswords {
		return limited("recipient count")
	}
	// Each primary key is a recipient once, judged by all the copies of its
	// certificate, and hidden if any of them was to be.
	// So do the copies given to sign with.
	own := slices.Clone(o.Sign.Revokers)
	for _, s := range o.Signers {
		own = append(own, s.Certificate)
	}
	hidden, err := oneEach(o.Hidden, o.Revokers, o.ClassicalOnly, to, own)
	if err != nil {
		return err
	}
	if to, err = oneEach(without(to, o.Hidden), o.Revokers, o.ClassicalOnly, own); err != nil {
		return err
	}
	// The other recipients may be the designated revokers of one.
	o.Revokers = slices.Concat(o.Revokers, to, hidden)
	var list []*recipient
	for i, c := range append(slices.Clip(to), hidden...) {
		r, err := newRecipient(c, o.HideRecipients || i >= len(to), &o)
		if err != nil {
			if c != nil {
				err = fmt.Errorf("openpgp: recipient %X: %w", c.Fingerprint(), err)
			}
			return err
		}
		list = append(list, r)
	}
	format := o.Format
	switch format {
	case FormatAuto:
		format = FormatSEIPD2
		if slices.ContainsFunc(list, func(r *recipient) bool { return !r.readsSEIPD2() }) {
			format = FormatSEIPD1
		}
	case FormatSEIPD1, FormatSEIPD2, FormatLibrePGP:
	default:
		return malformed("call: unknown message format")
	}
	cipherID, mode, err := chooseCipher(list, format != FormatSEIPD1, &o)
	if err != nil {
		return err
	}
	var signers []*signing
	signOpts := o.Sign
	if len(o.Signers) > 0 {
		// A copy of a signer's certificate may be among these.
		signOpts.Revokers = slices.Concat(signOpts.Revokers, o.Revokers)
		if signers, err = resolveSigners(o.Signers, &signOpts, true); err != nil {
			return err
		}
		for i, s := range signers {
			// A key that signs whole messages may take one digest only, as an
			// ssh-agent's does, so it keeps its own.
			if o.Signers[i].Hash == 0 && !msgsign.Whole(s.signer) {
				s.hash, s.id = recipientDigest(s, list, signOpts.Policy, signOpts.Time)
			}
		}
	}
	if !o.NoIntendedRecipients && !o.HideRecipients && len(o.Hidden)+len(o.Passwords) == 0 && len(to) <= maxIntended {
		for _, c := range to {
			signOpts.intended = append(signOpts.intended, append([]byte{c.Primary.Public.Version}, c.Fingerprint()...))
		}
	}
	switch o.Compression {
	case packet.Uncompressed, packet.ZIP, packet.ZLIB:
	default:
		return unsupported("writing this compression algorithm")
	}

	key := make([]byte, keySize(cipherID))
	defer clear(key)
	if _, err := io.ReadFull(o.Rand, key); err != nil {
		return err
	}
	var head []byte
	for _, r := range list {
		p, err := r.sessionPacket(cipherID, key, format == FormatSEIPD2, o.Rand)
		if err != nil {
			return err
		}
		if head, err = packet.AppendPacket(head, p); err != nil {
			return err
		}
	}
	for _, pass := range o.Passwords {
		p, err := passwordPacket(pass, cipherID, key, format, &o)
		if err != nil {
			return err
		}
		if head, err = packet.AppendPacket(head, p); err != nil {
			return err
		}
	}

	err = armored(dst, o.Armor, packet.ArmorMessage, format != FormatSEIPD2, func(w io.Writer) error {
		if _, err := w.Write(head); err != nil {
			return err
		}
		data, encrypted, err := encryptedData(w, format, cipherID, mode, key, o.Rand)
		if err != nil {
			return err
		}
		if err := compressed(data, o.Compression, func(w io.Writer) error {
			if len(signers) > 0 {
				return writeMessage(w, src, signers, &signOpts)
			}
			return writeLiteral(w, src, &signOpts)
		}); err != nil {
			return err
		}
		if err := data.Close(); err != nil {
			return err
		}
		return encrypted.Close()
	})
	if err == nil && o.OnSessionKey != nil {
		o.OnSessionKey(SessionKey{Cipher: cipherID, Key: slices.Clone(key)})
	}
	return err
}

// The most recipients and passwords of one message.
const (
	maxRecipients = 4096
	maxPasswords  = 16
	// maxIntended is the most recipients a signature names.
	maxIntended = 256
)

func encryptOptions(opts *EncryptOptions) EncryptOptions {
	var o EncryptOptions
	if opts != nil {
		o = *opts
	}
	if o.Policy == nil {
		o.Policy = stdpolicy.Get()
	}
	if o.Time.IsZero() {
		o.Time = time.Now()
	}
	if o.Rand == nil {
		o.Rand = rand.Reader
	}
	s := &o.Sign
	if s.Policy == nil {
		s.Policy = o.Policy
	}
	if s.Time.IsZero() {
		s.Time = o.Time
	}
	if s.Rand == nil {
		s.Rand = o.Rand
	}
	s.LibrePGP = s.LibrePGP || o.Format == FormatLibrePGP
	return o
}

// encryptedData starts the encrypted data packet and returns the writer of its
// plaintext and the packet to close after it.
func encryptedData(w io.Writer, format MessageFormat, c packet.CipherAlgorithm, mode packet.AEADAlgorithm, key []byte, random io.Reader) (io.WriteCloser, io.Closer, error) {
	h := &dataHeader{cipher: c, aead: mode, chunk: chunkOctet}
	tag := packet.TagIntegrityProtected
	var head []byte
	switch format {
	case FormatSEIPD1:
		head = []byte{1}
	case FormatSEIPD2:
		h.version, h.salt = 2, make([]byte, 32)
		if _, err := io.ReadFull(random, h.salt); err != nil {
			return nil, nil, err
		}
		head = append([]byte{2, byte(c), byte(mode), h.chunk}, h.salt...)
	case FormatLibrePGP:
		tag = packet.TagAEADEncrypted
		h.libre, h.iv = true, make([]byte, mode.NonceSize())
		if _, err := io.ReadFull(random, h.iv); err != nil {
			return nil, nil, err
		}
		head = append([]byte{1, byte(c), byte(mode), h.chunk}, h.iv...)
	}
	p := newPartialWriter(w, tag)
	if _, err := p.Write(head); err != nil {
		return nil, nil, err
	}
	if format == FormatSEIPD1 {
		block, err := modernBlock(c, key)
		if err != nil {
			return nil, nil, err
		}
		m, err := newMDCWriter(p, block, random)
		return m, p, err
	}
	ch, err := dataChunking(h, key)
	if err != nil {
		return nil, nil, err
	}
	return &aeadWriter{dst: p, c: ch}, p, nil
}

// compressed runs write on w, or on a compressed data packet in it (RFC 9580
// 5.6).
func compressed(w io.Writer, alg packet.CompressionAlgorithm, write func(io.Writer) error) error {
	if alg == packet.Uncompressed {
		return write(w)
	}
	p := newPartialWriter(w, packet.TagCompressedData)
	if _, err := p.Write([]byte{byte(alg)}); err != nil {
		return err
	}
	var z io.WriteCloser
	var err error
	if alg == packet.ZLIB {
		z = zlib.NewWriter(p)
	} else if z, err = flate.NewWriter(p, flate.DefaultCompression); err != nil {
		return err
	}
	if err := write(z); err != nil {
		return err
	}
	if err := z.Close(); err != nil {
		return err
	}
	return p.Close()
}

// writeLiteral writes src as a literal data packet of its own.
func writeLiteral(w io.Writer, src io.Reader, o *SignOptions) error {
	header, err := literalHeader(o)
	if err != nil {
		return err
	}
	p := newPartialWriter(w, packet.TagLiteralData)
	if _, err := p.Write(header); err != nil {
		return err
	}
	var content io.Writer = p
	if o.Text {
		content = &textWriter{w: content}
	}
	if _, err := io.Copy(content, src); err != nil {
		return err
	}
	return p.Close()
}

// EncryptBytes is Encrypt for data in memory.
func EncryptBytes(data []byte, to Keyring, opts *EncryptOptions) ([]byte, error) {
	var b bytes.Buffer
	if err := Encrypt(&b, bytes.NewReader(data), to, opts); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Decrypt writes the content of an encrypted message to dst. keys holds the
// caller's secret certificates, and may be nil when opts gives another way in.
//
// The content is streamed to dst as it is decrypted, before its integrity is
// known: when Decrypt returns an error, what was written must be thrown away.
// Version 2 and OCB data is written a chunk at a time, each chunk checked, but
// only the end shows that none is missing.
//
// A wrong key, a damaged session key and altered or truncated data are not told
// apart: the error matches both onecrypto.ErrWrongKey and
// onecrypto.ErrTampered. A locked key without its passphrase gives an error
// matching onecrypto.ErrPassphrase.
//
// The result is returned with the error when the message decrypted and only
// the signatures asked for by DecryptOptions.Verify failed. With several signers
// those succeed if one signature holds, as in [Verify]: a caller who needs all
// of them looks at each one, or sets AllSignatures.
func Decrypt(dst io.Writer, msg io.Reader, keys Keyring, opts *DecryptOptions) (*DecryptResult, error) {
	return newDecryption(keys, opts).run(dst, msg)
}

// DecryptBytes is Decrypt for data in memory. It returns no content with an
// error. It holds at most the MaxContentSize of the policy, and fails with an
// error matching onecrypto.ErrLimit on a longer content, however small the
// compressed message: use Decrypt for more.
func DecryptBytes(msg []byte, keys Keyring, opts *DecryptOptions) ([]byte, *DecryptResult, error) {
	d := newDecryption(keys, opts)
	content := held{max: d.v.limits.MaxContentSize}
	r, err := d.run(&content, bytes.NewReader(msg))
	if err != nil {
		clear(content.b.Bytes())
		return nil, r, err
	}
	return content.b.Bytes(), r, nil
}

// DecryptSessionKey recovers the session key of a message without decrypting
// its content, which therefore is not checked. So that the answer tells an
// attacker nothing, a session key packet that does not open with its recipient's
// key yields a stand-in session key and no error: the same one every time for
// the same key and packet.
//
// For a DecryptionKey the stand-in is the same only within one process.
//
// A DecryptionKey's Decrypter must likewise not answer a badly padded value with
// bytes that change from call to call; returning an error is enough.
func DecryptSessionKey(msg io.Reader, keys Keyring, opts *DecryptOptions) (*SessionKey, error) {
	d := newDecryption(keys, opts)
	in, err := binaryInput(msg)
	if err != nil {
		return nil, err
	}
	p, err := d.sessionPackets(packet.NewReader(in))
	if err != nil {
		return nil, err
	}
	h, err := readDataHeader(p.data.Tag, p.dataInput)
	if err != nil {
		return nil, err
	}
	list, err := d.sessionKeys(p, h)
	if err != nil {
		return nil, err
	}
	c, _ := selectKey(h, list, p.dataInput)
	to, _ := c.certificates()
	if to == nil && d.opts.SessionKey != nil {
		to = slices.Clone(d.opts.SessionKey.EncryptedTo)
	}
	return &SessionKey{Cipher: c.cipher, Key: c.key, EncryptedTo: to}, nil
}
