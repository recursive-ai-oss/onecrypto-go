package sshkey

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	//lint:ignore SA1019 legacy DSA keys are read, never made
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/bcryptpbkdf"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/pbe"
	"recursiveai.org/go/onecrypto/internal/pemutil"
	"recursiveai.org/go/onecrypto/policy"
)

const (
	magic           = "openssh-key-v1\x00"
	pemType         = "OPENSSH PRIVATE KEY"
	maxPrivateSize  = 1 << 20
	gcmNonceSize    = 12
	defaultRounds   = 24
	defaultCipher   = "aes256-ctr"
	writtenSaltSize = 16
)

type sshCipher struct {
	key, iv, block int
	gcm, cbc       bool
}

func cipherByName(name string) (sshCipher, bool) {
	switch name {
	case "none":
		return sshCipher{block: 8}, true
	case "aes128-ctr":
		return sshCipher{key: 16, iv: 16, block: 16}, true
	case "aes192-ctr":
		return sshCipher{key: 24, iv: 16, block: 16}, true
	case "aes256-ctr":
		return sshCipher{key: 32, iv: 16, block: 16}, true
	case "aes128-cbc":
		return sshCipher{key: 16, iv: 16, block: 16, cbc: true}, true
	case "aes192-cbc":
		return sshCipher{key: 24, iv: 16, block: 16, cbc: true}, true
	case "aes256-cbc":
		return sshCipher{key: 32, iv: 16, block: 16, cbc: true}, true
	case "aes128-gcm@openssh.com":
		return sshCipher{key: 16, iv: gcmNonceSize, block: 16, gcm: true}, true
	case "aes256-gcm@openssh.com":
		return sshCipher{key: 32, iv: gcmNonceSize, block: 16, gcm: true}, true
	}
	return sshCipher{}, false
}

// PrivateKey is an opened OpenSSH private key.
type PrivateKey struct {
	PublicKey *PublicKey
	Comment   string
	// Cipher and KDF name how the file was protected; "none" when it was not.
	Cipher, KDF string
	// Key is *rsa.PrivateKey, *ecdsa.PrivateKey or ed25519.PrivateKey. It is
	// nil for a security key, whose private part stays in the token.
	Key crypto.PrivateKey `json:"-"`
	// Flags and KeyHandle belong to security keys.
	Flags     uint8
	KeyHandle []byte `json:"-"`
	// Warnings says what was weak or legacy in the protection of the file: the
	// decisions of policy.Standard that are not Accepted. Reading enforces none
	// of them.
	Warnings []policy.Decision
}

// String does not show the key, so that printing or logging does not leak it.
func (PrivateKey) String() string { return "sshkey.PrivateKey" }

// GoString does the same for %#v.
func (v PrivateKey) GoString() string { return v.String() }

// Header is what a private key file shows without its passphrase. Nothing
// protects it from alteration until the key is opened.
type Header struct {
	Cipher, KDF string
	PublicKey   *PublicKey
}

type envelope struct {
	Header
	kdfOptions, private, tag []byte
}

func readEnvelope(data []byte, parsePublic func([]byte) (*PublicKey, error)) (envelope, error) {
	var v envelope
	if len(data) > maxPrivateSize {
		return v, errs.New(errs.ErrLimit, "sshkey: private key file too large")
	}
	if !bytes.HasPrefix(data, []byte(magic)) {
		block, rest, err := pemutil.Next(data)
		if err != nil || block == nil || block.Type != pemType || len(bytes.TrimSpace(rest)) != 0 {
			return v, malformed("private key file")
		}
		data = block.Bytes
		if !bytes.HasPrefix(data, []byte(magic)) {
			return v, malformed("private key file")
		}
	}
	r := NewReader(bytes.Clone(data[len(magic):]))
	var err error
	read := func() []byte {
		var b []byte
		if err == nil {
			b, err = r.Bytes()
		}
		return b
	}
	v.Cipher, v.KDF = string(read()), string(read())
	v.kdfOptions = read()
	if err != nil {
		return v, err
	}
	n, err := r.Uint32()
	if err != nil {
		return v, err
	}
	// OpenSSH writes and reads one key per file.
	if n != 1 {
		return v, unsupported("number of keys in the file")
	}
	public := read()
	v.private = read()
	if err != nil {
		return v, err
	}
	if v.PublicKey, err = parsePublic(public); err != nil {
		return v, err
	}
	c, ok := cipherByName(v.Cipher)
	if !ok {
		return v, unsupported("private key cipher")
	}
	tagSize := 0
	if c.gcm {
		tagSize = 16
	}
	if r.Len() != tagSize {
		return v, malformed("private key file: trailing data")
	}
	v.tag = r.b
	if len(v.private) == 0 || len(v.private)%c.block != 0 {
		return v, malformed("private key file: section length")
	}
	switch {
	case v.Cipher == "none" && v.KDF == "none" && len(v.kdfOptions) == 0:
	case v.Cipher != "none" && v.KDF == "bcrypt":
	case v.KDF != "none" && v.KDF != "bcrypt":
		return v, unsupported("private key derivation")
	default:
		return v, malformed("private key file: cipher and derivation disagree")
	}
	return v, nil
}

// Inspect reads the cipher and the public key of a private key file without
// its passphrase.
func Inspect(data []byte) (*Header, error) {
	v, err := readEnvelope(data, ParsePublicKey)
	if err != nil {
		return nil, err
	}
	return &v.Header, nil
}

// ParsePrivateKey opens an openssh-key-v1 private key, as PEM or as the binary
// form inside it.
//
// The passphrase is used only if the file is encrypted; nil means that there
// is none. A wrong passphrase and an altered file give the same error, which
// matches both onecrypto.ErrPassphrase and onecrypto.ErrTampered. Only the
// AES-GCM ciphers authenticate the file.
//
// The limits bound the work of the key derivation; the zero value means the
// defaults.
func ParsePrivateKey(data, passphrase []byte, limits policy.Limits) (*PrivateKey, error) {
	v, err := readEnvelope(data, ParsePublicKey)
	if err != nil {
		return nil, err
	}
	plain := v.private
	encrypted := v.Cipher != "none"
	if encrypted {
		if plain, err = decryptSection(limits.WithDefaults(), v, passphrase); err != nil {
			return nil, err
		}
	}
	k, err := readPrivate(plain, v.Header)
	// The key may alias the section only through the fields it copied.
	clear(plain)
	if err != nil && encrypted {
		return nil, pbe.ErrDecrypt
	}
	if err == nil {
		k.Warnings = protectionWarnings(v.Cipher)
	}
	return k, err
}

// protectionWarnings says what is legacy in the cipher of a private key file.
func protectionWarnings(name string) []policy.Decision {
	c, _ := cipherByName(name)
	if !c.cbc {
		return nil
	}
	algorithm := map[int]policy.Algorithm{16: policy.AES128CBC, 24: policy.AES192CBC, 32: policy.AES256CBC}[c.key]
	var p *policy.Policy
	if d := p.Check(algorithm, policy.UseDecrypt, time.Time{}); d.Verdict != policy.Accepted {
		return []policy.Decision{d}
	}
	return nil
}

func decryptSection(limits policy.Limits, v envelope, passphrase []byte) ([]byte, error) {
	r := NewReader(v.kdfOptions)
	salt, err := r.Bytes()
	if err != nil {
		return nil, err
	}
	rounds, err := r.Uint32()
	if err != nil || r.Len() != 0 || rounds == 0 || len(salt) == 0 {
		return nil, malformed("key derivation options")
	}
	if len(salt) > limits.MaxSaltSize {
		return nil, errs.New(errs.ErrLimit, "sshkey: salt too long")
	}
	if int64(rounds) > int64(limits.MaxBcryptRounds) {
		return nil, errs.New(errs.ErrLimit, "sshkey: too many bcrypt rounds")
	}
	if passphrase == nil {
		return nil, errs.New(errs.ErrPassphrase, "sshkey: the key is encrypted and no passphrase was given")
	}
	// OpenSSH has no encrypted key under an empty passphrase.
	if len(passphrase) == 0 {
		return nil, pbe.ErrDecrypt
	}
	c, _ := cipherByName(v.Cipher)
	material, err := bcryptpbkdf.Limits{MaxRounds: rounds}.Key(passphrase, salt, rounds, c.key+c.iv)
	if err != nil {
		return nil, err
	}
	defer clear(material)
	block, err := aes.NewCipher(material[:c.key])
	if err != nil {
		return nil, errs.Wrap(errs.ErrPolicy, "sshkey: AES not available", err)
	}
	iv := material[c.key:]
	out := make([]byte, len(v.private))
	switch {
	case c.gcm:
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, errs.Wrap(errs.ErrPolicy, "sshkey: GCM not available", err)
		}
		sealed := append(bytes.Clone(v.private), v.tag...)
		if out, err = aead.Open(out[:0], iv, sealed, nil); err != nil {
			return nil, pbe.ErrDecrypt
		}
	case c.cbc:
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, v.private)
	default:
		cipher.NewCTR(block, iv).XORKeyStream(out, v.private)
	}
	return out, nil
}

// readPrivate reads the private section and checks that it belongs to the
// public key outside it. plain is cleared by the caller.
func readPrivate(plain []byte, h Header) (*PrivateKey, error) {
	bad := malformed("private key")
	r := NewReader(plain)
	check1, err := r.Uint32()
	if err != nil {
		return nil, bad
	}
	check2, err := r.Uint32()
	if err != nil || check1 != check2 {
		return nil, bad
	}
	typ, err := r.text()
	if err != nil || typ != h.PublicKey.Type {
		return nil, bad
	}
	k := &PrivateKey{PublicKey: h.PublicKey, Cipher: h.Cipher, KDF: h.KDF}
	public := AppendString(nil, typ)
	// field reads one string, mp one mpint.
	field := func() []byte {
		var b []byte
		if err == nil {
			b, err = r.Bytes()
		}
		return b
	}
	mp := func() []byte {
		var b []byte
		if err == nil {
			b, err = r.Mpint()
		}
		return b
	}
	securityKey := func() {
		if err != nil {
			return
		}
		app := field()
		public = AppendString(public, app)
		var flags byte
		if err == nil {
			flags, err = r.Byte()
		}
		k.Flags, k.KeyHandle = flags, bytes.Clone(field())
		field() // reserved
	}
	switch typ {
	case KeyTypeED25519:
		pub, sec := field(), field()
		if err != nil || len(sec) != ed25519.PrivateKeySize {
			return nil, bad
		}
		key := ed25519.NewKeyFromSeed(sec[:ed25519.SeedSize])
		if !bytes.Equal(key[ed25519.SeedSize:], pub) || !bytes.Equal(sec[ed25519.SeedSize:], pub) {
			return nil, bad
		}
		public = AppendString(public, pub)
		k.Key = key
	case KeyTypeECDSAP256, KeyTypeECDSAP384, KeyTypeECDSAP521:
		curve, point, d := field(), field(), mp()
		if err != nil {
			return nil, bad
		}
		public = AppendString(AppendString(public, curve), point)
		key, err2 := ecdsaPrivate(string(curve), d, point)
		if err2 != nil {
			return nil, bad
		}
		k.Key = key
	case KeyTypeRSA:
		n, e, d, _, p, q := mp(), mp(), mp(), mp(), mp(), mp()
		if err != nil {
			return nil, bad
		}
		public = AppendMpint(AppendMpint(public, e), n)
		pub, err2 := rsaPublic(e, n)
		if err2 != nil || len(d) == 0 || len(d) > len(n) || len(p) == 0 || len(p) > len(n) || len(q) == 0 || len(q) > len(n) {
			return nil, bad
		}
		key := &rsa.PrivateKey{
			PublicKey: *pub,
			D:         new(big.Int).SetBytes(d),
			Primes:    []*big.Int{new(big.Int).SetBytes(p), new(big.Int).SetBytes(q)},
		}
		// Precompute derives the CRT values, which the file does not hold in
		// full, and Validate checks the key.
		key.Precompute()
		if key.Validate() != nil {
			return nil, bad
		}
		k.Key = key
	case KeyTypeSKED25519:
		public = AppendString(public, field())
		securityKey()
	case KeyTypeSKECDSA:
		curve, point := field(), field()
		public = AppendString(AppendString(public, curve), point)
		securityKey()
	case KeyTypeDSA:
		// Only ParseDSAPrivateKey reads an envelope with a public key of this
		// type.
		p, q, g, y, x := mp(), mp(), mp(), mp(), mp()
		if err != nil || len(x) == 0 || len(x) > 20 {
			return nil, bad
		}
		for _, v := range [][]byte{p, q, g, y} {
			public = AppendMpint(public, v)
		}
		// The public numbers must be those outside, which are checked.
		pub, ok := h.PublicKey.key.(*dsa.PublicKey)
		if !ok {
			return nil, bad
		}
		k.Key = &dsa.PrivateKey{PublicKey: *pub, X: new(big.Int).SetBytes(x)}
	default:
		return nil, bad
	}
	comment := field()
	if err != nil || !bytes.Equal(public, h.PublicKey.Blob) {
		return nil, bad
	}
	k.Comment = string(comment)
	// The rest is the padding 1, 2, 3, ...
	if r.Len() >= 16 {
		return nil, bad
	}
	for i, b := range r.b {
		if b != byte(i+1) {
			return nil, bad
		}
	}
	return k, nil
}

// ecdsaPrivate builds the standard type through PKCS #8, leaving the scalar
// arithmetic to the standard library.
func ecdsaPrivate(curve string, d, point []byte) (*ecdsa.PrivateKey, error) {
	c, _ := ecdsaCurve(curve)
	if c == nil {
		return nil, unsupported("curve")
	}
	pub, err := c.NewPublicKey(point)
	if err != nil {
		return nil, malformed("ECDSA key")
	}
	size := (len(point) - 1) / 2
	if len(d) > size {
		return nil, malformed("ECDSA key")
	}
	scalar := make([]byte, size)
	defer clear(scalar)
	copy(scalar[size-len(d):], d)
	priv, err := c.NewPrivateKey(scalar)
	if err != nil || !priv.PublicKey().Equal(pub) {
		return nil, malformed("ECDSA key")
	}
	p8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	defer clear(p8)
	k, err := x509.ParsePKCS8PrivateKey(p8)
	if err != nil {
		return nil, err
	}
	e, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, malformed("ECDSA key")
	}
	return e, nil
}

// MarshalOptions says how to protect a private key file. A nil pointer, and
// each zero field, mean the default.
type MarshalOptions struct {
	// Cipher is "aes256-ctr" by default. The other AES-CTR sizes and
	// "aes128-gcm@openssh.com" and "aes256-gcm@openssh.com" are written too.
	Cipher string
	// Rounds is the bcrypt round count, 24 by default.
	Rounds int
}

// MarshalPrivateKey writes an *rsa.PrivateKey, *ecdsa.PrivateKey or
// ed25519.PrivateKey in the openssh-key-v1 form, as PEM. A nil passphrase
// writes the key unencrypted; an empty one is refused.
func MarshalPrivateKey(key crypto.PrivateKey, comment string, passphrase []byte, opts *MarshalOptions) ([]byte, error) {
	var o MarshalOptions
	if opts != nil {
		o = *opts
	}
	var public *PublicKey
	var fields []byte
	var err error
	switch k := key.(type) {
	case ed25519.PrivateKey:
		if len(k) != ed25519.PrivateKeySize {
			return nil, malformed("Ed25519 private key")
		}
		pub := []byte(k[ed25519.SeedSize:])
		public, err = NewPublicKey(ed25519.PublicKey(pub))
		fields = AppendString(AppendString(fields, pub), []byte(k))
	case *ecdsa.PrivateKey:
		if public, err = NewPublicKey(&k.PublicKey); err != nil {
			return nil, err
		}
		e, err := k.ECDH()
		if err != nil {
			return nil, errs.Wrap(errs.ErrUnsupported, "sshkey: ECDSA private key", err)
		}
		r := NewReader(public.Blob)
		r.Bytes() // type
		curve, _ := r.Bytes()
		point, _ := r.Bytes()
		fields = AppendString(AppendString(fields, curve), point)
		fields = AppendMpint(fields, e.Bytes())
	case *rsa.PrivateKey:
		if len(k.Primes) != 2 {
			return nil, unsupported("RSA key with more than two primes")
		}
		if err := k.Validate(); err != nil {
			return nil, errs.New(errs.ErrFormat, "sshkey: invalid RSA private key")
		}
		k.Precompute()
		if public, err = NewPublicKey(&k.PublicKey); err != nil {
			return nil, err
		}
		for _, v := range []*big.Int{k.N, big.NewInt(int64(k.E)), k.D, k.Precomputed.Qinv, k.Primes[0], k.Primes[1]} {
			fields = AppendMpint(fields, v.Bytes())
		}
	default:
		return nil, unsupported("private key type")
	}
	if err != nil {
		return nil, err
	}

	name := "none"
	if passphrase != nil {
		if len(passphrase) == 0 {
			return nil, errs.New(errs.ErrPassphrase, "sshkey: empty passphrase; pass nil to write the key unencrypted")
		}
		name = o.Cipher
		if name == "" {
			name = defaultCipher
		}
	}
	c, ok := cipherByName(name)
	if !ok || passphrase != nil && (name == "none" || c.cbc) {
		return nil, unsupported("cipher for new keys: " + strings.ToValidUTF8(name, "?"))
	}

	var check [4]byte
	rand.Read(check[:])
	section := append(append([]byte(nil), check[:]...), check[:]...)
	section = AppendString(section, public.Type)
	section = append(section, fields...)
	section = AppendString(section, comment)
	for i := 1; len(section)%c.block != 0; i++ {
		section = append(section, byte(i))
	}
	clear(fields)
	defer clear(section)

	kdf, kdfOptions := "none", []byte(nil)
	private, tag := section, []byte(nil)
	if passphrase != nil {
		rounds := o.Rounds
		if rounds == 0 {
			rounds = defaultRounds
		}
		if rounds < 1 || int64(rounds) > 1<<20 {
			return nil, errs.New(errs.ErrPolicy, "sshkey: bcrypt round count out of range")
		}
		salt := make([]byte, writtenSaltSize)
		rand.Read(salt)
		material, err := bcryptpbkdf.Limits{MaxRounds: uint32(rounds)}.Key(passphrase, salt, uint32(rounds), c.key+c.iv)
		if err != nil {
			return nil, err
		}
		defer clear(material)
		block, err := aes.NewCipher(material[:c.key])
		if err != nil {
			return nil, errs.Wrap(errs.ErrPolicy, "sshkey: AES not available", err)
		}
		kdf = "bcrypt"
		kdfOptions = binary.BigEndian.AppendUint32(AppendString(nil, salt), uint32(rounds))
		if c.gcm {
			aead, err := cipher.NewGCM(block)
			if err != nil {
				return nil, errs.Wrap(errs.ErrPolicy, "sshkey: GCM not available", err)
			}
			// The key and nonce come from a fresh salt and are used once.
			sealed := aead.Seal(nil, material[c.key:], section, nil)
			private, tag = sealed[:len(section)], sealed[len(section):]
		} else {
			private = make([]byte, len(section))
			cipher.NewCTR(block, material[c.key:]).XORKeyStream(private, section)
		}
	}

	out := []byte(magic)
	out = AppendString(out, name)
	out = AppendString(out, kdf)
	out = AppendString(out, kdfOptions)
	out = binary.BigEndian.AppendUint32(out, 1)
	out = AppendString(out, public.Blob)
	out = AppendString(out, private)
	out = append(out, tag...)
	return pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: out}), nil
}
