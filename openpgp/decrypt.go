package openpgp

import (
	"bufio"
	"bytes"
	"crypto/cipher"
	"crypto/subtle"
	"errors"
	"io"
	"slices"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/stdpolicy"
	"recursiveai.org/go/onecrypto/legacy"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

// maxKeyOperations bounds the private key operations spent on one message.
const maxKeyOperations = 64

// maxChunkOctet is the largest chunk size octet read: 4 MiB chunks, the most
// RFC 9580 5.13.2 allows.
const maxChunkOctet = 16

// decryption holds what one call needs.
type decryption struct {
	opts   DecryptOptions
	v      *verifier
	keys   Keyring
	policy *policy.Policy
	unlock *unlocker
}

func newDecryption(keys Keyring, opts *DecryptOptions) *decryption {
	d := &decryption{keys: keys}
	if opts != nil {
		d.opts = *opts
	}
	if d.policy = d.opts.Policy; d.policy == nil {
		d.policy = stdpolicy.Get()
	}
	var verify VerifyOptions
	if d.opts.Verify != nil {
		verify = *d.opts.Verify
	}
	if verify.Policy == nil {
		verify.Policy = d.policy
	}
	// A revocation in a certificate given to decrypt with counts against a
	// signature inside, though not against decrypting. The copies of a signer's
	// certificate are joined into the one the result names, so these go without
	// their secret keys.
	revokers := slices.Clone(verify.Revokers)
	for _, c := range keys {
		revokers = append(revokers, withoutSecretKeys(c))
	}
	for _, x := range d.opts.External {
		if x.Subkey != nil && x.Subkey.cert != nil {
			revokers = append(revokers, withoutSecretKeys(x.Subkey.cert))
		}
	}
	verify.Revokers = revokers
	d.v = newVerifier(&verify)
	d.v.limits = d.policy.Limits.WithDefaults()
	d.unlock = newUnlocker(d.opts.Passphrase, &budget{limits: d.opts.Argon2})
	return d
}

// withoutSecretKeys is c with no secret key, for judging revocations by. A
// certificate that cannot be copied is kept, so that no revocation is lost.
func withoutSecretKeys(c *Certificate) *Certificate {
	if c == nil || !c.HasSecret() {
		return c
	}
	public, err := c.WithoutSecretsWithLocal()
	if err != nil {
		return c
	}
	return public
}

// sessionPackets are the packets ahead of the encrypted data.
type sessionPackets struct {
	public    []*packet.PublicKeySessionKey
	password  []*packet.SymmetricKeySessionKey
	count     int
	data      *packet.Header // the first packet that is none of them
	dataInput io.Reader
}

func (d *decryption) sessionPackets(r *packet.Reader) (*sessionPackets, error) {
	s := &sessionPackets{}
	budget, skipped := d.v.limits.MaxMessageOverhead, 0
	for {
		h, body, err := d.v.next(r, &skipped)
		if err != nil {
			if err == io.EOF {
				return nil, malformed("message: no data")
			}
			return nil, err
		}
		if h.Tag != packet.TagPublicKeySessionKey && h.Tag != packet.TagSymmetricKeySessionKey {
			s.data, s.dataInput = h, body
			return s, nil
		}
		if s.count++; s.count > d.v.limits.MaxRecipients {
			return nil, limited("session key packet count")
		}
		p, err := d.v.small(h.Tag, body, &budget)
		if err != nil {
			return nil, err
		}
		// Packets of unknown versions are for other readers.
		switch p := p.(type) {
		case *packet.PublicKeySessionKey:
			s.public = append(s.public, p)
		case *packet.SymmetricKeySessionKey:
			s.password = append(s.password, p)
		}
	}
}

// dataHeader is what precedes the ciphertext in an encrypted data packet.
type dataHeader struct {
	tag     packet.Tag
	version uint8 // of integrity protected data
	cipher  packet.CipherAlgorithm
	aead    packet.AEADAlgorithm
	chunk   uint8
	salt    []byte
	iv      []byte
	libre   bool
}

func (h *dataHeader) protection() Protection {
	switch {
	case h.libre:
		return ProtectionOCB
	case h.version == 2:
		return ProtectionAEAD
	case h.version == 1:
		return ProtectionMDC
	}
	return ProtectionNone
}

// chunked reports whether the packet names its cipher and uses an AEAD.
func (h *dataHeader) chunked() bool { return h.libre || h.version == 2 }

func readDataHeader(tag packet.Tag, r io.Reader) (*dataHeader, error) {
	h := &dataHeader{tag: tag}
	short := false
	read := func(n int) []byte {
		b := make([]byte, n)
		if _, err := io.ReadFull(r, b); err != nil {
			short = true
		}
		return b
	}
	bad := func() error { return malformed("encrypted data") }
	switch tag {
	case packet.TagSymmetricallyEncrypted:
		return h, nil
	case packet.TagIntegrityProtected:
		if h.version = read(1)[0]; !short && h.version == 1 {
			return h, nil
		}
		if !short && h.version != 2 {
			return nil, unsupported("this version of encrypted data")
		}
	case packet.TagAEADEncrypted:
		if v := read(1)[0]; !short && v != 1 {
			return nil, unsupported("this version of encrypted data")
		}
		h.libre = true
	default:
		return nil, bad()
	}
	b := read(3)
	h.cipher, h.aead, h.chunk = packet.CipherAlgorithm(b[0]), packet.AEADAlgorithm(b[1]), b[2]
	if short {
		return nil, bad()
	}
	if !isModern(h.cipher) || h.aead.NonceSize() == 0 {
		return nil, unsupported("this cipher or AEAD mode")
	}
	if h.chunk > maxChunkOctet {
		return nil, unsupported("chunks this large")
	}
	if h.libre {
		h.iv = read(h.aead.NonceSize())
	} else {
		h.salt = read(32)
	}
	if short {
		return nil, bad()
	}
	return h, nil
}

// sessionKeys returns the session keys that may be the message's: one for
// each key or passphrase tried on each packet, the real one or its stand-in.
// More than one means they have to be told apart by the data, which is the
// only thing the choice may depend on. A message that opens with none of them
// fails later in the one way an altered one does.
func (d *decryption) sessionKeys(s *sessionPackets, h *dataHeader) ([]candidate, error) {
	var dataCipher packet.CipherAlgorithm
	if h.chunked() {
		dataCipher = h.cipher
	}
	if k := d.opts.SessionKey; k != nil {
		return givenKey(k, dataCipher)
	}
	var list []candidate
	var locked, unreached, first error
	add := func(c candidate, seed, recipient, encrypted []byte) error {
		// Derived whether or not it is needed, so that both outcomes take the
		// same work.
		s, err := standIn(seed, recipient, encrypted, dataCipher)
		if err != nil {
			return err
		}
		if !c.ok || dataCipher != 0 && c.cipher != dataCipher || len(c.key) != keySize(c.cipher) || len(c.key) == 0 {
			s.recipient = c.recipient
			c = s
		}
		i := slices.IndexFunc(list, func(g candidate) bool { return g.cipher == c.cipher && subtle.ConstantTimeCompare(g.key, c.key) == 1 })
		if i < 0 {
			list = append(list, c)
		} else if c.recipient != nil {
			// Another key of the caller's that the message is encrypted to.
			list[i].also = append(list[i].also, c.recipient)
		}
		return nil
	}
	note := func(err error) {
		if first == nil {
			first = err
		}
	}
	operations, skipped := 0, false
	secret := secretKeys(d.keys)
	for _, p := range s.public {
		// RFC 9580 5.1: version 3 packets go with version 1 data, version 6
		// with version 2.
		if (p.Version == 6) != (h.version == 2) {
			continue
		}
		try := func(k *Key, ops func() (privateOps, error)) error {
			if !addressed(p, k) {
				return nil
			}
			// Beyond the bound the message is opened with what was found, or
			// not at all.
			if operations >= maxKeyOperations {
				skipped = true
				return nil
			}
			operations++
			// RFC 9980 4.3.1: never with data that has no integrity check.
			if isPostQuantum(p.Algorithm) && s.data.Tag == packet.TagSymmetricallyEncrypted {
				note(errs.New(errs.ErrPolicy, "openpgp: a post-quantum recipient of data without integrity protection"))
				return nil
			}
			if pub, err := publicEncryptionKey(k.Public); err == nil {
				if err := checkKey(d.policy, pub, policy.UseDecrypt, d.v.now).Err(); err != nil {
					note(err)
					return nil
				}
			}
			o, err := ops()
			if err != nil {
				if errors.Is(err, errs.ErrPassphrase) {
					locked = err
				} else {
					note(err)
				}
				return nil
			}
			c, encrypted, err := openPKESK(p, k, o, dataCipher)
			if err != nil {
				if errors.Is(err, errs.ErrKeyUnavailable) {
					unreached = err
				}
				note(err)
				return nil
			}
			c.recipient = k
			return add(c, o.seed, k.Fingerprint(), encrypted)
		}
		for _, x := range d.opts.External {
			if x.Subkey == nil {
				continue
			}
			err := try(x.Subkey, func() (privateOps, error) { return externalOps(x) })
			if err != nil {
				return nil, err
			}
		}
		for _, k := range secret {
			err := try(k, func() (privateOps, error) {
				priv, err := d.unlock.private(k)
				if err != nil {
					return privateOps{}, err
				}
				return opsFor(priv)
			})
			if err != nil {
				return nil, err
			}
		}
	}
	for _, pass := range d.opts.Passwords {
		for _, p := range s.password {
			switch {
			case h.version == 2 && p.Version != 6,
				h.version != 2 && p.Version == 6,
				h.version != 2 && !h.libre && p.Version != 4:
				continue
			}
			c, err := openSKESK(p, pass, dataCipher, d.unlock.budget)
			if err != nil {
				note(err)
				if errors.Is(err, errs.ErrLimit) {
					return nil, err
				}
				continue
			}
			encrypted, err := p.AppendBody(nil)
			if err != nil {
				return nil, err
			}
			if err := add(c, processSeed(), nil, encrypted); err != nil {
				return nil, err
			}
		}
	}
	switch {
	case len(list) > 0:
		return list, nil
	case skipped:
		return nil, limited("private key operation count")
	case locked != nil:
		return nil, locked
	// Reported only when nothing else gave a session key to try.
	case unreached != nil:
		return nil, unreached
	case first != nil:
		return nil, first
	}
	return nil, errs.New(errs.ErrWrongKey, "openpgp: no key or passphrase given is one the message was encrypted to")
}

// givenKey turns the caller's session key into candidates. Without a cipher,
// each one with a key of that size may be meant.
func givenKey(k *SessionKey, dataCipher packet.CipherAlgorithm) ([]candidate, error) {
	c := k.Cipher
	if dataCipher != 0 {
		if c != 0 && c != dataCipher {
			return nil, errs.ErrDecryption
		}
		c = dataCipher
	}
	var out []candidate
	for _, a := range []packet.CipherAlgorithm{packet.AES256, packet.AES192, packet.AES128, packet.TripleDES, packet.CAST5,
		packet.Blowfish, packet.IDEA, packet.Twofish, packet.Camellia128, packet.Camellia192, packet.Camellia256} {
		if (c == 0 || c == a) && keySize(a) == len(k.Key) {
			out = append(out, candidate{cipher: a, key: k.Key, ok: true})
		}
	}
	if out == nil {
		return nil, errs.ErrDecryption
	}
	return out, nil
}

// addressed reports whether the packet may be for the key: it names it, or
// names nobody and the algorithm fits.
func addressed(p *packet.PublicKeySessionKey, k *Key) bool {
	rsaKey := func(a packet.PublicKeyAlgorithm) bool { return a == packet.RSA || a == packet.RSAEncryptOnly }
	if k.Public.Algorithm != p.Algorithm && !(rsaKey(p.Algorithm) && rsaKey(k.Public.Algorithm)) {
		return false
	}
	if p.Version == 6 {
		return len(p.Fingerprint) == 0 || bytes.Equal(p.Fingerprint, k.Fingerprint())
	}
	return p.KeyID == [8]byte{} || p.KeyID == k.KeyID()
}

func externalOps(x DecryptionKey) (privateOps, error) {
	switch {
	case x.Agreer != nil:
		return privateOps{agreer: x.Agreer, seed: processSeed()}, nil
	case x.Decrypter != nil:
		return privateOps{decrypter: x.Decrypter, seed: processSeed()}, nil
	}
	return privateOps{}, errs.New(errs.ErrWrongKey, "openpgp: a decryption key without a private key")
}

// open returns the plaintext of the data under one session key.
func open(h *dataHeader, c candidate, src io.Reader) (io.Reader, error) {
	if h.chunked() {
		ch, err := dataChunking(h, c.key)
		if err != nil {
			return nil, err
		}
		return &aeadReader{src: src, c: ch}, nil
	}
	if h.version == 1 {
		stream, err := cfbDecrypter(c.cipher, c.key, make([]byte, c.cipher.BlockSize()))
		if err != nil {
			return nil, err
		}
		m, err := newMDCReader(&cfbReader{src, stream}, c.cipher.BlockSize())
		if err != nil {
			return nil, err
		}
		return m, nil
	}
	block, err := legacyBlock(c.cipher, c.key)
	if err != nil {
		return nil, err
	}
	r := &cfbReader{src, legacy.NewOpenPGPCFBDecrypter(block)}
	prefix := make([]byte, c.cipher.BlockSize()+2)
	if _, err := io.ReadFull(r, prefix); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			err = errs.ErrDecryption
		}
		return nil, err
	}
	return r, nil
}

// plausible reports whether the data under a session key starts like a
// message. It only chooses among several keys that could each be the one.
func plausible(h *dataHeader, c candidate, start []byte) bool {
	var first [1]byte
	if h.chunked() {
		r, err := open(h, c, bytes.NewReader(start))
		if err != nil {
			return false
		}
		if _, err := io.ReadFull(r, first[:]); err != nil {
			return false
		}
	} else {
		// Neither the Modification Detection Code nor anything else can be
		// checked on a part. The two repeated octets of the prefix weed out
		// wrong keys here, where the answer is not reported as an error.
		n := c.cipher.BlockSize()
		var stream cipher.Stream
		var err error
		if h.version == 1 {
			stream, err = cfbDecrypter(c.cipher, c.key, make([]byte, n))
		} else {
			var block legacy.Cipher
			if block, err = legacyBlock(c.cipher, c.key); err == nil {
				stream = legacy.NewOpenPGPCFBDecrypter(block)
			}
		}
		if err != nil || len(start) < n+3 {
			return false
		}
		plain := make([]byte, n+3)
		stream.XORKeyStream(plain, start[:n+3])
		if plain[n] != plain[n-2] || plain[n+1] != plain[n-1] {
			return false
		}
		first[0] = plain[n+2]
	}
	if first[0]&0x80 == 0 {
		return false
	}
	tag := packet.Tag(first[0] & 0x3f)
	if first[0]&0x40 == 0 {
		tag = packet.Tag(first[0]>>2) & 0x0f
	}
	switch tag {
	case packet.TagSignature, packet.TagOnePassSignature, packet.TagCompressedData, packet.TagMarker, packet.TagLiteralData, packet.TagPadding:
		return true
	}
	return false
}

// selectKey returns the candidate to decrypt with, and the data to decrypt.
func selectKey(h *dataHeader, list []candidate, src io.Reader) (candidate, io.Reader) {
	if len(list) == 1 {
		return list[0], src
	}
	size := 64
	if h.chunked() {
		size = 1<<(h.chunk+6) + 2*tagSize
	}
	br := bufio.NewReaderSize(src, size)
	// A read error comes back when the data is read for real.
	start, _ := br.Peek(size)
	for _, c := range list {
		if plausible(h, c, start) {
			return c, br
		}
	}
	return list[0], br
}

func (d *decryption) run(dst io.Writer, msg io.Reader) (*DecryptResult, error) {
	in, err := binaryInput(msg)
	if err != nil {
		return nil, err
	}
	outer := packet.NewReader(in)
	s, err := d.sessionPackets(outer)
	if err != nil {
		return nil, err
	}
	digest := d.opts.Verify != nil
	finish := func(r *DecryptResult, m *message) (*DecryptResult, error) {
		r.Result = *m.result
		if digest {
			return r, d.v.conclude(&r.Result, m.signatures, m.meta)
		}
		return r, nil
	}
	switch tag := s.data.Tag; tag {
	case packet.TagIntegrityProtected, packet.TagAEADEncrypted:
	case packet.TagSymmetricallyEncrypted:
		if !d.opts.AllowUnauthenticated {
			return nil, errs.New(errs.ErrPolicy, "openpgp: the data has no integrity protection")
		}
	case packet.TagLiteralData, packet.TagCompressedData, packet.TagOnePassSignature, packet.TagSignature:
		if s.count > 0 {
			return nil, malformed("message")
		}
		if !d.opts.AllowUnencrypted {
			return nil, errs.New(errs.ErrPolicy, "openpgp: the message is not encrypted")
		}
		m, err := d.v.message(dst, &putBack{h: s.data, body: s.dataInput, rest: outer}, false, digest)
		if err != nil {
			return nil, err
		}
		return finish(&DecryptResult{Protection: NotEncrypted}, m)
	default:
		return nil, malformed("message")
	}
	h, err := readDataHeader(s.data.Tag, s.dataInput)
	if err != nil {
		return nil, err
	}
	if h.chunked() {
		if err := cipherAllowed(h.cipher, d.policy, d.v.now); err != nil {
			return nil, err
		}
	}
	list, err := d.sessionKeys(s, h)
	if err != nil {
		return nil, err
	}
	c, data := selectKey(h, list, s.dataInput)
	plain, err := open(h, c, data)
	if err != nil {
		return nil, err
	}
	// What a private key opened says whom the content was encrypted to; a
	// supplied session key says it itself, or VerifyOptions does.
	encryptedTo, opened := c.certificates()
	if opened == nil && d.opts.SessionKey != nil {
		if to := d.opts.SessionKey.EncryptedTo; len(to) > 0 {
			encryptedTo, opened = slices.Clone(to), [][]byte{to}
		}
	}
	if opened != nil {
		d.v.encryptedTo = opened
	}
	m, err := d.v.message(dst, packet.NewReader(plain), false, digest)
	// Whatever the content turned out to be, the data is read to its end and
	// authenticated: a failure there is the one that counts.
	if _, derr := io.Copy(io.Discard, plain); derr != nil {
		return nil, derr
	}
	if err != nil {
		if h.version == 0 && !h.libre {
			// Without integrity a wrong key shows only as nonsense.
			return nil, errs.ErrDecryption
		}
		return nil, err
	}
	if err := cipherAllowed(c.cipher, d.policy, d.v.now); err != nil {
		return nil, err
	}
	skipped := 0
	if _, _, err := d.v.next(outer, &skipped); err != io.EOF {
		if err == nil {
			return nil, malformed("message: data after the encrypted data")
		}
		return nil, err
	}
	r := &DecryptResult{Protection: h.protection(), RecipientKey: c.recipient, EncryptedTo: encryptedTo}
	if d.opts.ExportSessionKey {
		r.SessionKey = &SessionKey{Cipher: c.cipher, Key: slices.Clone(c.key), EncryptedTo: slices.Clone(encryptedTo)}
	}
	return finish(r, m)
}
