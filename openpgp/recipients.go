package openpgp

// Choosing the recipients' keys and writing what each one needs to recover the
// session key (RFC 9580 5.1 and 5.3).

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rsa"
	"crypto/sha256"
	"fmt"
	"io"
	"slices"

	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/keywrap"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/x448"
)

var errNoEncryptionKey = errs.New(errs.ErrPolicy, "openpgp: no key of the certificate may receive encrypted data")

// recipient is one certificate's encryption key and what the certificate says
// it reads.
type recipient struct {
	key    *Key
	pub    crypto.PublicKey
	hidden bool
	// From the self-signature: the features, preferred ciphers and digests
	// and preferred pairs of cipher and AEAD.
	features, ciphers, hashes, suites []byte
}

func (r *recipient) readsSEIPD2() bool {
	return r.key.Public.Version == 6 || len(r.features) > 0 && r.features[0]&0x08 != 0
}

// newRecipient selects the newest encryption key of the certificate that can
// be written to.
func newRecipient(c *Certificate, hidden bool, o *EncryptOptions) (*recipient, error) {
	if c == nil {
		return nil, malformed("recipient: no certificate")
	}
	var best *recipient
	var refused, refusedQuantum error
	classical := slices.ContainsFunc(o.ClassicalOnly, func(other *Certificate) bool {
		return other != nil && slices.Equal(other.Fingerprint(), c.Fingerprint())
	})
	// A post-quantum key is taken before a classical one, however new.
	rank := func(k *Key) int {
		if a := k.Public.Algorithm; a == packet.Kyber || isPostQuantum(a) {
			return 1
		}
		return 0
	}
	keys, unjudged, limited := c.encryptionKeys(o.Time, o.Policy, o.Revokers)
	for _, k := range keys {
		if classical && rank(k) != 0 {
			continue
		}
		pub, err := writableRecipient(k.Public)
		if err == nil {
			err = checkKey(o.Policy, pub, policy.UseEncrypt, o.Time).Err()
		}
		if err == nil && k.Public.Version == 5 && o.Format != FormatLibrePGP {
			err = errLibrePGPKey
		}
		if err != nil {
			refused = err
			if rank(k) != 0 {
				refusedQuantum = err
			}
			continue
		}
		if best == nil || rank(k) > rank(best.key) || rank(k) == rank(best.key) && k.Public.Created >= best.key.Public.Created {
			best = &recipient{key: k, pub: pub, hidden: hidden}
		}
	}
	// A key left unjudged may be the one to use, above all a post-quantum one.
	if len(unjudged) > 0 && (best == nil || rank(best.key) == 0 && !classical && slices.ContainsFunc(unjudged, func(k *Key) bool { return rank(k) != 0 })) {
		return nil, errs.Wrap(errs.ErrLimit, "openpgp: too many signatures to check", errNoEncryptionKey)
	}
	if best == nil {
		if limited {
			return nil, errs.Wrap(errs.ErrLimit, "openpgp: too many signatures to check", errNoEncryptionKey)
		}
		if refused != nil {
			return nil, refused
		}
		return nil, errNoEncryptionKey
	}
	// Falling back to the classical key unasked would give up the protection
	// the holder of the certificate offers.
	if refusedQuantum != nil && rank(best.key) == 0 {
		return nil, fmt.Errorf("openpgp: the post-quantum key of a recipient cannot be used, and ClassicalOnly does not name it: %w", refusedQuantum)
	}
	preference := c.preferences(o.Time, o.Policy)
	best.features = preference(packet.SubFeatures)
	best.ciphers = preference(packet.SubPreferredSymmetric)
	best.hashes = preference(packet.SubPreferredHash)
	best.suites = preference(packet.SubPreferredAEADSuites)
	if rank(best.key) != 0 || rank(c.Primary) != 0 {
		best.impliesAES256()
	}
	return best, nil
}

// impliesAES256 adds what a certificate with a post-quantum key supports
// whether it says so or not, after what it lists (RFC 9980 7.1).
func (r *recipient) impliesAES256() {
	if !slices.Contains(r.ciphers, byte(packet.AES256)) {
		r.ciphers = append(slices.Clip(r.ciphers), byte(packet.AES256))
	}
	if !hasPair(r.suites, packet.AES256, packet.OCB) {
		r.suites = append(slices.Clip(r.suites[:len(r.suites)&^1]), byte(packet.AES256), byte(packet.OCB))
	}
}

func writableRecipient(k *packet.PublicKey) (crypto.PublicKey, error) {
	if k.Version < 4 {
		return nil, unsupported("encrypting to a version 3 key")
	}
	switch k.Algorithm {
	case packet.RSA, packet.RSAEncryptOnly, packet.ECDH, packet.X25519, packet.X448, packet.Kyber,
		packet.MLKEM768X25519, packet.MLKEM1024X448:
		return publicEncryptionKey(k)
	}
	return nil, unsupported("encrypting with this algorithm")
}

// writableCiphers are the ciphers of new data, best first. Camellia is written
// only when the caller names it.
var writableCiphers = []packet.CipherAlgorithm{packet.AES256, packet.AES192, packet.AES128}

func cipherName(c packet.CipherAlgorithm, aead bool) policy.Algorithm {
	switch c {
	case packet.AES128, packet.Camellia128:
		if aead {
			return policy.AES128GCM
		}
		return policy.AES128CBC
	case packet.AES192, packet.Camellia192:
		if aead {
			return policy.AES192GCM
		}
		return policy.AES192CBC
	}
	if aead {
		return policy.AES256GCM
	}
	return policy.AES256CBC
}

// chooseCipher selects the cipher and, for data in AEAD form, the mode. What
// the recipients prefer can lower the choice no further than AES-128, which
// every implementation reads (RFC 9580 9.3).
func chooseCipher(list []*recipient, aead bool, o *EncryptOptions) (packet.CipherAlgorithm, packet.AEADAlgorithm, error) {
	allowed := func(c packet.CipherAlgorithm) bool {
		return o.Policy.Check(cipherName(c, aead), policy.UseEncrypt, o.Time).Err() == nil
	}
	c, mode := o.Cipher, o.AEAD
	if c != 0 && !isModern(c) {
		return 0, 0, errs.New(errs.ErrPolicy, "openpgp: this cipher is never written")
	}
	if mode != 0 && mode.NonceSize() == 0 {
		return 0, 0, unsupported("this AEAD mode")
	}
	all := func(ok func(*recipient) bool) bool {
		return !slices.ContainsFunc(list, func(r *recipient) bool { return !ok(r) })
	}
	if c == 0 && aead && mode == 0 {
		// The first recipient's order among the pairs all of them list.
		if len(list) > 0 {
			s := list[0].suites
			for i := 0; i+1 < len(s); i += 2 {
				pc, pm := packet.CipherAlgorithm(s[i]), packet.AEADAlgorithm(s[i+1])
				if slices.Contains(writableCiphers, pc) && pm.NonceSize() != 0 && allowed(pc) &&
					all(func(r *recipient) bool { return hasPair(r.suites, pc, pm) }) {
					return pc, pm, nil
				}
			}
		}
	}
	if c == 0 {
		for _, w := range writableCiphers {
			// RFC 9580 5.2.3.14: AES-128 is implied by every list.
			if allowed(w) && all(func(r *recipient) bool { return w == packet.AES128 || slices.Contains(r.ciphers, byte(w)) }) {
				c = w
				break
			}
		}
		if c == 0 {
			return 0, 0, errs.New(errs.ErrPolicy, "openpgp: the policy allows no cipher that every recipient reads")
		}
	} else if !allowed(c) {
		return 0, 0, o.Policy.Check(cipherName(c, aead), policy.UseEncrypt, o.Time).Err()
	}
	if aead && mode == 0 {
		mode = packet.OCB // RFC 9580 9.6: the mode every reader has
	}
	return c, mode, nil
}

func hasPair(suites []byte, c packet.CipherAlgorithm, m packet.AEADAlgorithm) bool {
	for i := 0; i+1 < len(suites); i += 2 {
		if suites[i] == byte(c) && suites[i+1] == byte(m) {
			return true
		}
	}
	return false
}

// sessionPacket encrypts the session key to the recipient, in a version 6
// packet for data of version 2 and a version 3 packet otherwise.
func (r *recipient) sessionPacket(c packet.CipherAlgorithm, key []byte, v6 bool, random io.Reader) (*packet.PublicKeySessionKey, error) {
	k := r.key.Public
	p := &packet.PublicKeySessionKey{Version: 3, Algorithm: k.Algorithm}
	if v6 {
		p.Version = 6
		if !r.hidden {
			p.KeyVersion, p.Fingerprint = k.Version, r.key.Fingerprint()
		}
	} else if !r.hidden {
		p.KeyID = r.key.KeyID()
	}
	// The key with its two octet sum, and in version 3 packets the cipher
	// ahead of it (RFC 9580 5.1).
	sum := checksum(key)
	value := append(slices.Clone(key), byte(sum>>8), byte(sum))
	if !v6 {
		value = append([]byte{byte(c)}, value...)
	}
	defer func() { clear(value) }()

	// RFC 9980 4.3.1 and draft-koch-librepgp 5.1: the cipher of a composite
	// packet is AES.
	if (k.Algorithm == packet.Kyber || isPostQuantum(k.Algorithm)) && !v6 && (c < packet.AES128 || c > packet.AES256) {
		return nil, errs.New(errs.ErrPolicy, "openpgp: this key takes AES session keys only")
	}

	switch k.Algorithm {
	case packet.MLKEM768X25519, packet.MLKEM1024X448:
		pub := r.pub.(*kemPublicKey)
		ephemeral, shared, err := ephemeralAgreement(pub.ecc, random)
		if err != nil {
			return nil, err
		}
		defer clear(shared)
		quantum, ciphertext := pub.pq.Encapsulate()
		defer clear(quantum)
		kek := compositeKEK(k.Algorithm, quantum, shared, ephemeral, pub.point)
		defer clear(kek)
		wrapped, err := wrap(kek, key)
		if err != nil {
			return nil, err
		}
		p.Fields = slices.Concat(ephemeral, ciphertext)
		if v6 {
			p.Fields = append(p.Fields, byte(len(wrapped)))
		} else {
			p.Fields = append(p.Fields, byte(len(wrapped)+1), byte(c))
		}
		p.Fields = append(p.Fields, wrapped...)

	case packet.Kyber:
		if v6 {
			return nil, unsupported("a LibrePGP key in this format")
		}
		pub := r.pub.(*kemPublicKey)
		ephemeral, shared, err := kyberEncapsulate(kyberCurve(k.Curve), pub, random)
		if err != nil {
			return nil, err
		}
		defer clear(shared)
		quantum, ciphertext := pub.pq.Encapsulate()
		defer clear(quantum)
		kek := kyberKEK(kyberCurve(k.Curve), shared, ephemeral, pub.point, quantum, ciphertext, c, r.key.Fingerprint())
		defer clear(kek)
		wrapped, err := wrap(kek, key)
		if err != nil {
			return nil, err
		}
		// The point is a string of octets whose length the bit count gives.
		bits := 8 * len(ephemeral)
		p.Fields = append([]byte{byte(bits >> 8), byte(bits)}, ephemeral...)
		p.Fields = append(append(p.Fields, be32(uint32(len(ciphertext)))...), ciphertext...)
		p.Fields = append(append(p.Fields, byte(c), byte(len(wrapped))), wrapped...)

	case packet.RSA, packet.RSAEncryptOnly:
		pub := r.pub.(*rsa.PublicKey)
		m, err := rsa.EncryptPKCS1v15(random, pub, value)
		if err != nil {
			return nil, errs.Wrap(errs.ErrUnsupported, "openpgp: RSA encryption failed", err)
		}
		p.Fields = appendMPI(nil, m)

	case packet.ECDH:
		point, shared, err := ephemeralAgreement(r.pub, random)
		if err != nil {
			return nil, err
		}
		defer clear(shared)
		kek, err := ecdhKDF(r.key, shared)
		if err != nil {
			return nil, err
		}
		defer clear(kek)
		// RFC 9580 11.5: padded to hide the size of the key.
		n := 40
		if len(value) >= n {
			n = (len(value)/8 + 1) * 8
		}
		pad := n - len(value)
		for range pad {
			value = append(value, byte(pad))
		}
		wrapped, err := wrap(kek, value)
		if err != nil {
			return nil, err
		}
		// RFC 9580 9.2 and LibrePGP: the native curves' points carry 0x40.
		if slices.Equal(k.Curve, oidCurve25519) || slices.Equal(k.Curve, oidX448) {
			point = append([]byte{0x40}, point...)
		}
		p.Fields = append(append(appendMPI(nil, point), byte(len(wrapped))), wrapped...)

	case packet.X25519, packet.X448:
		ephemeral, shared, err := ephemeralAgreement(r.pub, random)
		if err != nil {
			return nil, err
		}
		defer clear(shared)
		kek, err := hkdfRecipient(k.Algorithm, ephemeral, k.Raw, shared)
		if err != nil {
			return nil, err
		}
		defer clear(kek)
		wrapped, err := wrap(kek, key)
		if err != nil {
			return nil, err
		}
		n := len(wrapped)
		if !v6 {
			n++
		}
		p.Fields = append(slices.Clone(ephemeral), byte(n))
		if !v6 {
			p.Fields = append(p.Fields, byte(c))
		}
		p.Fields = append(p.Fields, wrapped...)
	}
	return p, nil
}

func wrap(kek, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	return keywrap.Wrap(block, key)
}

// ephemeralAgreement generates a key on the recipient's curve and returns its
// public key and the shared secret.
func ephemeralAgreement(to crypto.PublicKey, random io.Reader) (public, shared []byte, err error) {
	switch to := to.(type) {
	case *ecdh.PublicKey:
		k, err := to.Curve().GenerateKey(random)
		if err != nil {
			return nil, nil, err
		}
		shared, err = k.ECDH(to)
		if err != nil {
			return nil, nil, malformed("recipient's public key")
		}
		return k.PublicKey().Bytes(), shared, nil
	case *brainpool.PublicKey:
		k, err := brainpool.GenerateKey(to.Curve(), random)
		if err != nil {
			return nil, nil, err
		}
		shared, err = k.ECDH(to)
		if err != nil {
			return nil, nil, malformed("recipient's public key")
		}
		return k.PublicKey().Bytes(), shared, nil
	case *x448.PublicKey:
		k, err := x448.GenerateKey(random)
		if err != nil {
			return nil, nil, err
		}
		shared, err = k.ECDH(to)
		if err != nil {
			return nil, nil, malformed("recipient's public key")
		}
		return k.PublicKey().Bytes(), shared, nil
	}
	return nil, nil, unsupported("encrypting with this key")
}

// The iterated S2K counts written: the default, and the least accepted, which
// hashes 65536 octets (RFC 9580 3.7.1.3).
const (
	defaultS2KCount = 0xff
	minS2KCount     = 0x60
)

// passwordPacket writes the session key under a password: Argon2id with AEAD
// for version 2 data (RFC 9580 5.3.2), iterated SHA-256 otherwise, with OCB
// for LibrePGP and CFB for version 1 data.
func passwordPacket(pass []byte, c packet.CipherAlgorithm, key []byte, format MessageFormat, o *EncryptOptions) (*packet.SymmetricKeySessionKey, error) {
	if len(pass) == 0 {
		return nil, errs.New(errs.ErrPassphrase, "openpgp: an empty password protects nothing")
	}
	s := &packet.SymmetricKeySessionKey{Version: 4, Cipher: c}
	kind := packet.S2KIterated
	switch format {
	case FormatSEIPD2:
		s.Version, kind = 6, packet.S2KArgon2
	case FormatLibrePGP:
		s.Version = 5
	}
	count := o.S2KCount
	if count == 0 {
		count = defaultS2KCount
	}
	if count < minS2KCount {
		return nil, errs.New(errs.ErrPolicy, "openpgp: the string-to-key count is too low")
	}
	spec, err := newS2K(kind, count, o.Rand)
	if err != nil {
		return nil, err
	}
	s.S2K = *spec
	derived, err := (&budget{}).deriveKey(spec, pass, keySize(c))
	if err != nil {
		return nil, err
	}
	defer clear(derived)
	if s.Version == 4 {
		block, err := modernBlock(c, derived)
		if err != nil {
			return nil, err
		}
		s.Data = append([]byte{byte(c)}, key...)
		//lint:ignore SA1019 OpenPGP defines this packet in CFB mode
		cipher.NewCFBEncrypter(block, make([]byte, block.BlockSize())).XORKeyStream(s.Data, s.Data)
		return s, nil
	}
	s.AEAD = packet.OCB
	info := []byte{0xc3, s.Version, byte(s.Cipher), byte(s.AEAD)}
	kek := derived
	if s.Version == 6 {
		if kek, err = hkdfKey(sha256.New, derived, nil, info, len(derived)); err != nil {
			return nil, err
		}
		defer clear(kek)
	}
	aead, err := newAEAD(s.AEAD, c, kek)
	if err != nil {
		return nil, err
	}
	s.IV = make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(o.Rand, s.IV); err != nil {
		return nil, err
	}
	s.Data = aead.Seal(nil, s.IV, key, info)
	return s, nil
}
