package openpgp

// Session keys as recipients receive them (RFC 9580 5.1 and 5.3).

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"errors"
	"fmt"
	"hash"
	"slices"
	"sync"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/keyapi"
	"recursiveai.org/go/onecrypto/keywrap"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/x448"
)

// candidate is a session key that may be the message's. When ok is false the
// key is not meaningful, and nothing observable may depend on why, or on ok
// itself: it is replaced by the stand-in of the same trial.
type candidate struct {
	cipher    packet.CipherAlgorithm
	key       []byte
	ok        bool
	recipient *Key
	// also are further keys that gave the same session key.
	also []*Key
}

// certificates returns the primary key fingerprint of the recipient's
// certificate, and those of all certificates whose keys gave the session key.
func (c candidate) certificates() (recipient []byte, all [][]byte) {
	for i, k := range append([]*Key{c.recipient}, c.also...) {
		if k == nil || k.Certificate() == nil {
			continue
		}
		to := k.Certificate().Fingerprint()
		if i == 0 {
			recipient = slices.Clone(to)
		}
		all = append(all, to)
	}
	return recipient, all
}

// privateOps are the private operations one recipient key offers: the key of
// a certificate, or one held elsewhere.
type privateOps struct {
	rsa       *rsa.PrivateKey
	decrypter crypto.Decrypter
	agreer    keyapi.KeyAgreer
	// seed derives the stand-in session keys.
	seed []byte
	kem  *kemPrivateKey
}

// processSeed serves where no private key is at hand to derive from.
var processSeed = sync.OnceValue(func() []byte {
	b := make([]byte, sha256.Size)
	rand.Read(b)
	return b
})

// standIn is the session key used when a trial yields none. It depends only on
// the private key and the encrypted key, so that a message that does not open
// behaves the same however often it is sent, as one that does would. A random
// one would tell a sender of crafted RSA values which of them are well padded
// (RFC 9580 13.5).
func standIn(seed, recipient, encrypted []byte, c packet.CipherAlgorithm) (candidate, error) {
	if len(seed) == 0 {
		// Without a secret anyone could compute the stand-in.
		return candidate{}, errors.New("openpgp: no secret for a stand-in session key")
	}
	if c == 0 {
		c = packet.AES256
	}
	info := []byte("openpgp stand-in session key")
	info = append(info, byte(len(recipient)))
	info = append(info, recipient...)
	info = append(info, encrypted...)
	key, err := hkdfKey(sha256.New, seed, nil, info, keySize(c))
	return candidate{cipher: c, key: key}, err
}

func opsFor(priv any) (privateOps, error) {
	if k, ok := priv.(*rsa.PrivateKey); ok {
		// From the private key, so that every process that holds it answers
		// alike.
		d := k.D.FillBytes(make([]byte, k.Size()))
		defer clear(d)
		seed := sha256.Sum256(d)
		return privateOps{rsa: k, seed: seed[:]}, nil
	}
	if k, ok := priv.(*kemPrivateKey); ok {
		return privateOps{kem: k, seed: k.seed}, nil
	}
	a, err := keyapi.Agreer(priv)
	return privateOps{agreer: a, seed: processSeed()}, err
}

// sessionValue splits what a public key encrypted: a cipher octet in version
// 3 packets, the key, and its two octet sum (RFC 9580 5.1). keyLen is the
// size the data packet implies, or zero when the cipher octet says.
func sessionValue(m []byte, withCipher bool, keyLen int) (c candidate) {
	if withCipher {
		if len(m) < 1 {
			return c
		}
		c.cipher = packet.CipherAlgorithm(m[0])
		m = m[1:]
		keyLen = keySize(c.cipher)
	}
	fields, sumOK := cutChecksum(m)
	c.key = slices.Clone(fields)
	c.ok = sumOK && keyLen != 0 && len(fields) == keyLen
	return c
}

// rsaSession decrypts a PKCS#1 v1.5 session key. Bad padding is not told apart
// from a bad value: neither yields a key (RFC 9580 13.5).
// The only error is that a key held elsewhere was never asked to work.
func rsaSession(ops privateOps, ciphertext []byte, withCipher bool, keyLen int) (candidate, error) {
	var out candidate
	if ops.rsa == nil {
		m, err := ops.decrypter.Decrypt(rand.Reader, ciphertext, nil)
		if err != nil {
			return out, unavailable(err)
		}
		defer clear(m)
		return sessionValue(m, withCipher, keyLen), nil
	}
	lengths := []int{keyLen + 2}
	switch {
	case withCipher && keyLen == 0:
		// The cipher is named inside, so each size a cipher has is tried, with
		// the same work whatever the padding is.
		lengths = []int{16 + 3, 24 + 3, 32 + 3}
	case withCipher:
		// The data packet names the cipher, so only its size can be right.
		lengths = []int{keyLen + 3}
	}
	for _, n := range lengths {
		// What bad padding leaves behind: no cipher and no checksum fits it.
		m := bytes.Repeat([]byte{0xff}, n)
		// The error is for a ciphertext no padding could make valid, and
		// leaves m as it is.
		_ = rsa.DecryptPKCS1v15SessionKey(rand.Reader, ops.rsa, ciphertext, m)
		if c := sessionValue(m, withCipher, keyLen); c.ok {
			out = c
		}
		clear(m)
	}
	return out, nil
}

// unavailable returns what to report when a key held elsewhere was never asked
// to work, and nil for every other outcome. Passing this one on is safe
// because whoever marked it says it happened before the ciphertext was sent and
// cannot depend on it. Every other error, whatever its code, may be the key's
// answer to the ciphertext.
func unavailable(err error) error {
	if errors.Is(err, errs.ErrKeyUnavailable) {
		return fmt.Errorf("openpgp: the private key is not available: %w", err)
	}
	return nil
}

// ecdhKDF derives the key that wraps the session key (RFC 9580 11.5).
func ecdhKDF(k *Key, shared []byte) (kek []byte, err error) {
	pub := k.Public
	if len(pub.KDF) != 3 || pub.KDF[0] != 1 {
		return nil, unsupported("these ECDH parameters")
	}
	var h hash.Hash
	switch packet.HashAlgorithm(pub.KDF[1]) {
	case packet.SHA256:
		h = sha256.New()
	case packet.SHA384:
		h = sha512.New384()
	case packet.SHA512:
		h = sha512.New()
	default:
		return nil, unsupported("this ECDH key derivation hash")
	}
	wrap := packet.CipherAlgorithm(pub.KDF[2])
	if wrap < packet.AES128 || wrap > packet.AES256 {
		return nil, unsupported("this ECDH key wrapping cipher")
	}
	fingerprint := k.Fingerprint()
	if pub.Version == 5 {
		fingerprint = fingerprint[:20] // LibrePGP
	}
	h.Write([]byte{0, 0, 0, 1})
	h.Write(shared)
	h.Write(append([]byte{byte(len(pub.Curve))}, pub.Curve...))
	h.Write([]byte{byte(packet.ECDH), 3, 1, pub.KDF[1], pub.KDF[2]})
	h.Write([]byte("Anonymous Sender    "))
	h.Write(fingerprint)
	return h.Sum(nil)[:keySize(wrap)], nil
}

func unwrap(kek, wrapped []byte) ([]byte, bool) {
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, false
	}
	m, err := keywrap.Unwrap(block, wrapped)
	return m, err == nil
}

// unpad removes the PKCS#5 padding of an ECDH session key, which may be longer
// than a block to hide the key's size.
func unpad(m []byte) ([]byte, bool) {
	if len(m) == 0 || len(m) > 255 {
		return nil, false
	}
	n := len(m)
	pad := int(m[n-1])
	good := subtle.ConstantTimeLessOrEq(1, pad) & subtle.ConstantTimeLessOrEq(pad, n)
	for i := range n {
		inPad := subtle.ConstantTimeLessOrEq(n-i, pad)
		good &= subtle.ConstantTimeByteEq(m[i], byte(pad)) | (inPad ^ 1)
	}
	if good != 1 {
		return nil, false
	}
	return m[:n-pad], true
}

// hkdfRecipient is the key that wraps a session key for X25519 and X448 (RFC
// 9580 5.1.6 and 5.1.7).
func hkdfRecipient(alg packet.PublicKeyAlgorithm, ephemeral, recipient, shared []byte) ([]byte, error) {
	ikm := slices.Concat(ephemeral, recipient, shared)
	defer clear(ikm)
	if alg == packet.X448 {
		return hkdfKey(sha512.New, ikm, nil, []byte("OpenPGP X448"), 32)
	}
	return hkdfKey(sha256.New, ikm, nil, []byte("OpenPGP X25519"), 16)
}

// openPKESK decrypts a public-key session key packet with the key of k.
// dataCipher is what the data packet names, or zero. An error is about what is
// public: an unsupported or malformed packet or key, or a key held elsewhere
// that was never asked to work. Everything that depends
// on the private key only clears ok.
//
// encrypted is what the stand-in session key is derived from. An RSA value is
// taken as the integer the private operation sees, so that two encodings of it
// get the same stand-in, as they get the same real key. A point is taken as its
// octets: X25519 ignores the top bit of one, so two encodings of a point can
// get different stand-ins.
func openPKESK(p *packet.PublicKeySessionKey, k *Key, ops privateOps, dataCipher packet.CipherAlgorithm) (out candidate, encrypted []byte, err error) {
	bad := func() error { return malformed("public-key session key") }
	v3 := p.Version == 3
	encrypted = p.Fields
	switch p.Algorithm {
	case packet.RSA, packet.RSAEncryptOnly:
		m, rest, err := packet.ParseMPIs(p.Fields, 1, policy.Limits{})
		if err != nil || len(rest) != 0 {
			return out, nil, bad()
		}
		pub, err := publicKey(k.Public)
		if err != nil {
			return out, nil, err
		}
		r, ok := pub.(*rsa.PublicKey)
		if !ok || (ops.rsa == nil && ops.decrypter == nil) {
			return out, nil, unsupported("this key for RSA decryption")
		}
		// Leading zero octets and the stated bit count do not change the
		// integer.
		c := leftPad(packet.NewMPI(m[0].Bytes).Bytes, r.Size())
		if c == nil {
			return out, nil, bad()
		}
		encrypted = c
		// RFC 8017 7.2.2: a value not below the modulus is no ciphertext.
		if bytes.Compare(c, r.N.FillBytes(make([]byte, r.Size()))) < 0 {
			if out, err = rsaSession(ops, c, v3, keySize(dataCipher)); err != nil {
				return out, nil, err
			}
		}
	case packet.ECDH:
		m, rest, err := packet.ParseMPIs(p.Fields, 1, policy.Limits{})
		if err != nil || len(rest) < 1 || int(rest[0]) != len(rest)-1 || ops.agreer == nil {
			return out, nil, bad()
		}
		point := m[0].Bytes
		// The native curves put 0x40 before the point; LibrePGP may leave it
		// out for X448.
		switch {
		case slices.Equal(k.Public.Curve, oidCurve25519):
			if len(point) != 33 || point[0] != 0x40 {
				return out, nil, bad()
			}
			point = point[1:]
		case slices.Equal(k.Public.Curve, oidX448):
			point = unprefixed(point, x448.PublicKeySize)
		}
		encrypted = slices.Concat(point, rest)
		shared, err := ops.agreer.SharedSecret(point)
		if err != nil {
			return out, encrypted, unavailable(err)
		}
		defer clear(shared)
		kek, err := ecdhKDF(k, shared)
		if err != nil {
			return out, nil, err
		}
		defer clear(kek)
		padded, ok := unwrap(kek, rest[1:])
		if !ok {
			return out, encrypted, nil
		}
		defer clear(padded)
		if value, ok := unpad(padded); ok {
			out = sessionValue(value, v3, keySize(dataCipher))
		}
	case packet.X25519, packet.X448:
		size := 32
		if p.Algorithm == packet.X448 {
			size = 56
		}
		f := p.Fields
		if len(f) < size+1 || int(f[size]) != len(f)-size-1 || ops.agreer == nil {
			return out, nil, bad()
		}
		ephemeral, wrapped := f[:size], f[size+1:]
		c := dataCipher
		if v3 {
			// The cipher octet is in the clear, and always AES.
			if len(wrapped) < 1 {
				return out, nil, bad()
			}
			c, wrapped = packet.CipherAlgorithm(wrapped[0]), wrapped[1:]
		}
		shared, err := ops.agreer.SharedSecret(ephemeral)
		if err != nil {
			return out, encrypted, unavailable(err)
		}
		defer clear(shared)
		kek, err := hkdfRecipient(p.Algorithm, ephemeral, k.Public.Raw, shared)
		if err != nil {
			return out, nil, err
		}
		defer clear(kek)
		key, ok := unwrap(kek, wrapped)
		out = candidate{cipher: c, key: key, ok: ok && len(key) == keySize(c) && len(key) != 0}
	case packet.MLKEM768X25519, packet.MLKEM1024X448:
		if p.Algorithm != k.Public.Algorithm || ops.kem == nil {
			return out, nil, unsupported("this key for this algorithm")
		}
		params, size := mlkemParameters(p.Algorithm)
		n := size + params.CiphertextSize()
		f := p.Fields
		if len(f) < n+1 || int(f[n]) != len(f)-n-1 {
			return out, nil, bad()
		}
		ephemeral, ciphertext, wrapped := f[:size], f[size:n], f[n+1:]
		c := dataCipher
		if v3 {
			if len(wrapped) < 1 {
				return out, nil, bad()
			}
			if c, wrapped = packet.CipherAlgorithm(wrapped[0]), wrapped[1:]; c < packet.AES128 || c > packet.AES256 {
				return out, nil, bad()
			}
		}
		shared, err := ops.kem.ecc.SharedSecret(ephemeral)
		if err != nil {
			return out, encrypted, unavailable(err)
		}
		defer clear(shared)
		// ML-KEM rejects a bad ciphertext implicitly; only its length fails.
		quantum, err := ops.kem.pq.Decapsulate(ciphertext)
		if err != nil {
			return out, nil, bad()
		}
		defer clear(quantum)
		kek := compositeKEK(p.Algorithm, quantum, shared, ephemeral, ops.kem.point)
		defer clear(kek)
		key, ok := unwrap(kek, wrapped)
		out = candidate{cipher: c, key: key, ok: ok && len(key) == keySize(c) && len(key) != 0}
	case packet.Kyber:
		if p.Algorithm != k.Public.Algorithm || ops.kem == nil || !v3 {
			return out, nil, unsupported("this key for this algorithm")
		}
		m, rest, err := packet.ParseMPIs(p.Fields, 1, policy.Limits{})
		if err != nil || len(rest) < 4 {
			return out, nil, bad()
		}
		size := ops.kem.pq.Parameters().CiphertextSize()
		if len(rest) < 4+size+2 || rest[0] != 0 || rest[1] != 0 || int(rest[2])<<8|int(rest[3]) != size {
			return out, nil, bad()
		}
		ciphertext, tail := rest[4:4+size], rest[4+size:]
		c, wrapped := packet.CipherAlgorithm(tail[0]), tail[2:]
		if c < packet.AES128 || c > packet.AES256 || int(tail[1]) != len(wrapped) {
			return out, nil, bad()
		}
		curve := kyberCurve(k.Public.Curve)
		ephemeral := nativePoint(curve, m[0].Bytes)
		// Without the bit count and any prefix, so that one point has one form.
		encrypted = slices.Concat(ephemeral, rest)
		shared, err := kyberShared(curve, ops.kem.ecc, ephemeral)
		if err != nil {
			return out, encrypted, unavailable(err)
		}
		defer clear(shared)
		quantum, err := ops.kem.pq.Decapsulate(ciphertext)
		if err != nil {
			return out, nil, bad()
		}
		defer clear(quantum)
		kek := kyberKEK(curve, shared, ephemeral, ops.kem.point, quantum, ciphertext, c, k.Fingerprint())
		defer clear(kek)
		key, ok := unwrap(kek, wrapped)
		out = candidate{cipher: c, key: key, ok: ok && len(key) == keySize(c) && len(key) != 0}
		return out, encrypted, nil
	default:
		return out, nil, unsupported("this public-key encryption algorithm")
	}
	if !v3 {
		out.cipher = dataCipher
	}
	return out, encrypted, nil
}

// openSKESK derives the session key of a passphrase packet. An error is about
// the packet or the limits, not about the passphrase.
func openSKESK(s *packet.SymmetricKeySessionKey, pass []byte, dataCipher packet.CipherAlgorithm, b *budget) (candidate, error) {
	var out candidate
	if s.Opaque != nil {
		return out, unsupported("this session key packet")
	}
	size := keySize(s.Cipher)
	if size == 0 {
		return out, unsupported("this cipher")
	}
	derived, err := b.deriveKey(&s.S2K, pass, size)
	if err != nil {
		return out, err
	}
	if s.Version == 4 {
		if len(s.Data) == 0 {
			return candidate{cipher: s.Cipher, key: derived, ok: true}, nil
		}
		defer clear(derived)
		if len(s.Data) < 2 || len(s.Data) > 33 {
			return out, malformed("symmetric-key session key")
		}
		stream, err := cfbDecrypter(s.Cipher, derived, make([]byte, s.Cipher.BlockSize()))
		if err != nil {
			return out, err
		}
		plain := make([]byte, len(s.Data))
		stream.XORKeyStream(plain, s.Data)
		c := packet.CipherAlgorithm(plain[0])
		return candidate{cipher: c, key: plain[1:], ok: keySize(c) == len(plain)-1}, nil
	}
	defer clear(derived)
	info := []byte{0xc3, s.Version, byte(s.Cipher), byte(s.AEAD)}
	kek := derived
	if s.Version == 6 {
		if kek, err = hkdfKey(sha256.New, derived, nil, info, size); err != nil {
			return out, err
		}
		defer clear(kek)
	}
	aead, err := newAEAD(s.AEAD, s.Cipher, kek)
	if err != nil {
		return out, err
	}
	if len(s.IV) != aead.NonceSize() {
		return out, malformed("symmetric-key session key")
	}
	key, err := aead.Open(nil, s.IV, s.Data, info)
	return candidate{cipher: dataCipher, key: key, ok: err == nil}, nil
}
