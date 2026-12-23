package openpgp

import (
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/md5"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"hash"
	"io"
	"math/big"
	"slices"

	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/ed448"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/x448"
)

var (
	oidCurve25519 = []byte{0x2b, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01}
	oidX448       = []byte{0x2b, 0x65, 0x6f}
)

var (
	errWrongPassphrase = errs.New(errs.ErrPassphrase, "openpgp: wrong passphrase")
	errNoPassphrase    = errs.New(errs.ErrPassphrase, "openpgp: the secret key is locked and no passphrase was given")
	errNoSecret        = errs.New(errs.ErrWrongKey, "openpgp: the secret key is not in the certificate")
)

// unlocker opens secret keys during one call, asking for each passphrase once.
type unlocker struct {
	passphrase PassphraseFunc
	budget     *budget
	done       map[*Key]unlocked
}

type unlocked struct {
	key any
	err error
}

func newUnlocker(p PassphraseFunc, b *budget) *unlocker {
	return &unlocker{passphrase: p, budget: b, done: map[*Key]unlocked{}}
}

// private returns the private key of k: *rsa.PrivateKey, *ecdsa.PrivateKey,
// *ecdh.PrivateKey, *brainpool.PrivateKey, *x448.PrivateKey,
// ed25519.PrivateKey or ed448.PrivateKey.
func (u *unlocker) private(k *Key) (any, error) {
	if r, ok := u.done[k]; ok {
		return r.key, r.err
	}
	var r unlocked
	fields, err := u.fields(k)
	if err == nil {
		if r.key, err = parseKept(k, fields); err != nil {
			// A two octet checksum lets some wrong passphrases through.
			if p := k.Secret.Protection.Usage; p != 0 && p != 253 && p != 254 {
				err = errWrongPassphrase
			}
		}
		clear(fields)
	}
	r.err = err
	u.done[k] = r
	return r.key, r.err
}

// parseKept is parsePrivate, kept between calls for an RSA key held
// unprotected. A locked key is built, and dropped, by each call that opens it.
func parseKept(k *Key, fields []byte) (any, error) {
	switch k.Public.Algorithm {
	case packet.RSA, packet.RSASignOnly, packet.RSAEncryptOnly:
		if k.memo != nil && k.Secret.Protection.Usage == 0 {
			return k.memo.rsaPrivate(k.Public, fields)
		}
	}
	return parsePrivate(k.Public, fields)
}

// fields returns a copy of the plain secret fields of k, without checksum.
func (u *unlocker) fields(k *Key) ([]byte, error) {
	s := k.Secret
	// GnuPG exports the unprotected secret of a Kyber key in a form of its own,
	// its mode 1003.
	if s != nil && s.Algorithm == packet.Kyber && isGnuPGComposite(s.Protection.S2K) {
		return gnupgCompositeFields(&s.PublicKey, s.Data)
	}
	if s == nil || s.Protection.S2K != nil && s.Protection.S2K.Type == packet.S2KGNU {
		return nil, errNoSecret
	}
	if s.Protection.Usage == 0 {
		if s.Version == 6 {
			return slices.Clone(s.Data), nil
		}
		plain, ok := cutChecksum(slices.Clone(s.Data))
		if !ok {
			return nil, malformed("secret key checksum")
		}
		return plain, nil
	}
	if u.passphrase == nil {
		return nil, errNoPassphrase
	}
	pass, err := u.passphrase(k)
	if err != nil {
		return nil, errs.Wrap(errs.ErrPassphrase, "openpgp: no passphrase", err)
	}
	if pass == nil {
		return nil, errNoPassphrase
	}
	return openSecret(s, pass, u.budget)
}

func isGnuPGComposite(s *packet.S2K) bool {
	return s != nil && s.Type == packet.S2KGNU && len(s.Extra) == 5 && s.Extra[4] == 3
}

// cutChecksum checks and removes the two octet sum that ends b.
func cutChecksum(b []byte) ([]byte, bool) {
	if len(b) < 2 {
		return nil, false
	}
	plain := b[:len(b)-2]
	var want [2]byte
	sum := checksum(plain)
	want[0], want[1] = byte(sum>>8), byte(sum)
	return plain, subtle.ConstantTimeCompare(want[:], b[len(plain):]) == 1
}

func checksum(b []byte) uint16 {
	var s uint16
	for _, c := range b {
		s += uint16(c)
	}
	return s
}

func secretTag(s *packet.SecretKey) byte { return 0xc0 | byte(s.Tag()) }

// secretAEAD returns the AEAD and associated data that protect a secret key,
// as RFC 9580 3.7.2.1 defines them, or as LibrePGP does (without HKDF).
func secretAEAD(s *packet.SecretKey, derived []byte, libre bool) (cipher.AEAD, []byte, error) {
	p := &s.Protection
	key, ad := derived, []byte{secretTag(s)}
	if libre {
		ad = append(ad, byte(p.Cipher), byte(p.AEAD))
	} else {
		info := string([]byte{secretTag(s), s.Version, byte(p.Cipher), byte(p.AEAD)})
		var err error
		if key, err = hkdf.Key(sha256.New, derived, nil, info, len(derived)); err != nil {
			return nil, nil, err
		}
		defer clear(key)
	}
	ad, err := s.PublicKey.AppendBody(ad)
	if err != nil {
		return nil, nil, err
	}
	a, err := newAEAD(p.AEAD, p.Cipher, key)
	return a, ad, err
}

func openSecret(s *packet.SecretKey, pass []byte, b *budget) ([]byte, error) {
	p := &s.Protection
	if p.Opaque != nil || s.Version < 4 {
		return nil, unsupported("this secret key protection")
	}
	size := keySize(p.Cipher)
	if size == 0 {
		return nil, unsupported("the cipher of the secret key")
	}
	var derived []byte
	if p.Usage >= 253 {
		if p.S2K == nil {
			return nil, malformed("secret key")
		}
		var err error
		if derived, err = b.deriveKey(p.S2K, pass, size); err != nil {
			return nil, err
		}
	} else {
		// The oldest form: the key is the MD5 digest of the passphrase.
		if size != md5.Size {
			return nil, unsupported("this secret key protection")
		}
		sum := md5.Sum(pass)
		derived = sum[:]
	}
	defer clear(derived)
	if p.Usage == 253 {
		if len(p.IV) != p.AEAD.NonceSize() {
			return nil, unsupported("this secret key protection")
		}
		for _, libre := range []bool{s.Version == 5, true} {
			a, ad, err := secretAEAD(s, derived, libre)
			if err != nil {
				return nil, err
			}
			if plain, err := a.Open(nil, p.IV, s.Data, ad); err == nil {
				return plain, nil
			}
			if s.Version != 4 {
				break
			}
		}
		return nil, errWrongPassphrase
	}
	if len(p.IV) != p.Cipher.BlockSize() {
		return nil, malformed("secret key IV")
	}
	stream, err := cfbDecrypter(p.Cipher, derived, p.IV)
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(s.Data))
	stream.XORKeyStream(plain, s.Data)
	if p.Usage == 254 {
		if len(plain) >= sha1.Size {
			n := len(plain) - sha1.Size
			sum := sha1.Sum(plain[:n])
			if subtle.ConstantTimeCompare(sum[:], plain[n:]) == 1 {
				return plain[:n], nil
			}
		}
	} else if fields, ok := cutChecksum(plain); ok {
		return fields, nil
	}
	clear(plain)
	return nil, errWrongPassphrase
}

// secretValue returns the single secret value of an elliptic curve key: an
// integer of at most size octets, padded to size.
func secretValue(fields []byte, size int) ([]byte, error) {
	m, rest, err := packet.ParseMPIs(fields, 1, policy.Limits{})
	if err != nil || len(rest) != 0 {
		return nil, malformed("secret key")
	}
	b := leftPad(m[0].Bytes, size)
	if b == nil {
		return nil, malformed("secret key")
	}
	return b, nil
}

// parsePrivate builds the private key and checks that it belongs to the public
// one, so that a certificate with altered public parameters cannot make the
// secret be used with them.
func parsePrivate(pub *packet.PublicKey, fields []byte) (any, error) {
	bad := malformed("secret key")
	mismatch := errs.New(errs.ErrFormat, "openpgp: the secret key does not belong to the public key")
	native := func(size int) ([]byte, error) {
		if len(fields) != size {
			return nil, bad
		}
		return slices.Clone(fields), nil
	}
	match := func(a, b []byte) error {
		if !slices.Equal(a, b) {
			return mismatch
		}
		return nil
	}
	mpi := func(i int) []byte {
		if i < len(pub.MPIs) {
			return pub.MPIs[i].Bytes
		}
		return nil
	}
	switch pub.Algorithm {
	case packet.RSA, packet.RSASignOnly, packet.RSAEncryptOnly:
		m, rest, err := packet.ParseMPIs(fields, 4, policy.Limits{})
		if err != nil || len(rest) != 0 {
			return nil, bad
		}
		p, err := publicKey(pub)
		if err != nil {
			return nil, err
		}
		// crypto/rsa takes the private values as big integers.
		num := func(i int) *big.Int { return new(big.Int).SetBytes(m[i].Bytes) }
		k := &rsa.PrivateKey{PublicKey: *p.(*rsa.PublicKey), D: num(0), Primes: []*big.Int{num(1), num(2)}}
		k.Precompute()
		if k.Validate() != nil {
			return nil, mismatch
		}
		return k, nil
	case packet.ECDSA, packet.ECDH:
		if c := brainpoolCurve(pub.Curve); c != nil {
			d, err := secretValue(fields, c.Size())
			if err != nil {
				return nil, err
			}
			k, err := brainpool.NewPrivateKey(c, d)
			if err != nil {
				return nil, bad
			}
			return k, match(k.PublicKey().Bytes(), mpi(0))
		}
		if pub.Algorithm == packet.ECDH && slices.Equal(pub.Curve, oidCurve25519) {
			// RFC 9580 5.5.5.6.1: the scalar is stored big-endian.
			d, err := secretValue(fields, 32)
			if err != nil {
				return nil, err
			}
			slices.Reverse(d)
			k, err := ecdh.X25519().NewPrivateKey(d)
			if err != nil {
				return nil, bad
			}
			return k, match(append([]byte{0x40}, k.PublicKey().Bytes()...), mpi(0))
		}
		if pub.Algorithm == packet.ECDH && slices.Equal(pub.Curve, oidX448) {
			d, err := secretValue(fields, x448.PrivateKeySize)
			if err != nil {
				return nil, err
			}
			k, err := x448.NewPrivateKey(d)
			if err != nil {
				return nil, bad
			}
			return k, match(k.PublicKey().Bytes(), unprefixed(mpi(0), x448.PublicKeySize))
		}
		var curve elliptic.Curve
		var dh ecdh.Curve
		switch {
		case slices.Equal(pub.Curve, oidP256):
			curve, dh = elliptic.P256(), ecdh.P256()
		case slices.Equal(pub.Curve, oidP384):
			curve, dh = elliptic.P384(), ecdh.P384()
		case slices.Equal(pub.Curve, oidP521):
			curve, dh = elliptic.P521(), ecdh.P521()
		default:
			return nil, unsupported("this curve")
		}
		d, err := secretValue(fields, (curve.Params().N.BitLen()+7)/8)
		if err != nil {
			return nil, err
		}
		k, err := dh.NewPrivateKey(d)
		if err != nil {
			return nil, bad
		}
		point := k.PublicKey().Bytes()
		if err := match(point, mpi(0)); err != nil || pub.Algorithm == packet.ECDH {
			return k, err
		}
		n := len(point) / 2
		return &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(point[1 : 1+n]), Y: new(big.Int).SetBytes(point[1+n:])}, D: new(big.Int).SetBytes(d)}, nil
	case packet.EdDSALegacy, packet.Ed25519, packet.Ed448:
		p, err := publicKey(pub)
		if err != nil {
			return nil, err
		}
		var seed []byte
		size := ed25519.SeedSize
		if _, ok := p.(ed448.PublicKey); ok {
			size = ed448.SeedSize
		}
		if pub.Algorithm == packet.EdDSALegacy {
			seed, err = secretValue(fields, size)
		} else {
			seed, err = native(size)
		}
		if err != nil {
			return nil, err
		}
		if size == ed448.SeedSize {
			k := ed448.NewKeyFromSeed(seed)
			return k, match(k.Public().(ed448.PublicKey), p.(ed448.PublicKey))
		}
		k := ed25519.NewKeyFromSeed(seed)
		return k, match(k.Public().(ed25519.PublicKey), p.(ed25519.PublicKey))
	case packet.X25519:
		d, err := native(32)
		if err != nil {
			return nil, err
		}
		k, err := ecdh.X25519().NewPrivateKey(d)
		if err != nil {
			return nil, bad
		}
		return k, match(k.PublicKey().Bytes(), pub.Raw)
	case packet.X448:
		d, err := native(x448.PrivateKeySize)
		if err != nil {
			return nil, err
		}
		k, err := x448.NewPrivateKey(d)
		if err != nil {
			return nil, bad
		}
		return k, match(k.PublicKey().Bytes(), pub.Raw)
	case packet.MLDSA65Ed25519, packet.MLDSA87Ed448, packet.SLHDSASHAKE128s, packet.SLHDSASHAKE128f,
		packet.SLHDSASHAKE256s:
		return parseSigningKey(pub, fields)
	case packet.Kyber, packet.MLKEM768X25519, packet.MLKEM1024X448:
		return parseDecapsulationKey(pub, fields)
	}
	return nil, unsupported("this secret key algorithm")
}

// unprefixed removes the 0x40 that LibrePGP and RFC 9580 put before a native
// point.
func unprefixed(b []byte, size int) []byte {
	if len(b) == size+1 && b[0] == 0x40 {
		return b[1:]
	}
	return b
}

func hkdfKey(h func() hash.Hash, secret, salt, info []byte, n int) ([]byte, error) {
	return hkdf.Key(h, secret, salt, string(info), n)
}

// lockSecret sets the secret data of s to fields, encrypted under the
// passphrase, or plain when there is none. Version 6 keys use Argon2 and OCB
// (RFC 9580 3.7.2.1), version 4 keys the iterated SHA-256 and CFB that every
// implementation reads.
func lockSecret(s *packet.SecretKey, fields, pass []byte, random io.Reader) error {
	p := &s.Protection
	*p = packet.Protection{}
	if pass == nil {
		s.Data = slices.Clone(fields)
		if s.Version != 6 {
			sum := checksum(fields)
			s.Data = append(s.Data, byte(sum>>8), byte(sum))
		}
		return nil
	}
	if len(pass) == 0 {
		return errs.New(errs.ErrPassphrase, "openpgp: an empty passphrase protects nothing; pass nil for no protection")
	}
	if s.Version < 4 {
		return unsupported("protecting a version 3 key")
	}
	p.Cipher = packet.AES256
	var err error
	if s.Version >= 5 {
		p.Usage, p.AEAD = 253, packet.OCB
		kind := packet.S2KArgon2
		if s.Version == 5 {
			kind = packet.S2KIterated
		}
		if p.S2K, err = newS2K(kind, 0xff, random); err != nil {
			return err
		}
		p.IV = make([]byte, p.AEAD.NonceSize())
	} else {
		p.Usage = 254
		if p.S2K, err = newS2K(packet.S2KIterated, 0xff, random); err != nil {
			return err
		}
		p.IV = make([]byte, p.Cipher.BlockSize())
	}
	if _, err := io.ReadFull(random, p.IV); err != nil {
		return err
	}
	derived, err := (&budget{}).deriveKey(p.S2K, pass, keySize(p.Cipher))
	if err != nil {
		return err
	}
	defer clear(derived)
	if p.Usage == 253 {
		a, ad, err := secretAEAD(s, derived, s.Version == 5)
		if err != nil {
			return err
		}
		s.Data = a.Seal(nil, p.IV, fields, ad)
		return nil
	}
	block, err := modernBlock(p.Cipher, derived)
	if err != nil {
		return err
	}
	sum := sha1.Sum(fields)
	s.Data = append(slices.Clone(fields), sum[:]...)
	//lint:ignore SA1019 OpenPGP defines its data in CFB mode
	cipher.NewCFBEncrypter(block, p.IV).XORKeyStream(s.Data, s.Data)
	return nil
}

// newS2K returns a specifier with a fresh salt: Argon2id with the second
// parameters of RFC 9106 4, or iterated SHA-256 with the coded count.
func newS2K(kind, count uint8, random io.Reader) (*packet.S2K, error) {
	s := &packet.S2K{Type: kind}
	if kind == packet.S2KArgon2 {
		s.Salt, s.Passes, s.Parallelism, s.MemoryExponent = make([]byte, 16), 3, 4, 16
	} else {
		s.Salt, s.Hash, s.Count = make([]byte, 8), packet.SHA256, count
	}
	_, err := io.ReadFull(random, s.Salt)
	return s, err
}
