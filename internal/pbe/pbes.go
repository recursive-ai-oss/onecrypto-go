package pbe

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/md5"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/asn1"
	"hash"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/legacy"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/scrypt"
)

// Object identifiers of RFC 8018, RFC 7292, RFC 7914 and NIST.
var (
	OIDPBKDF2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	OIDPBES2  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	OIDPBMAC1 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 14}
	oidScrypt = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11591, 4, 11}

	oidPBEWithMD5AndDES  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 3}
	oidPBEWithSHA1AndDES = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 10}
	oidP12With3KeyDES    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 3}
	oidP12With2KeyDES    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 4}
	oidP12With128BitRC2  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 5}
	oidP12With40BitRC2   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 6}

	oidHMACWithSHA1 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 7}
	oidDESEDE3CBC   = asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 7}
)

// prfs are the HMAC functions of RFC 8018 B.1.
var prfs = []struct {
	name    string
	oid     asn1.ObjectIdentifier
	newHash func() hash.Hash
}{
	{"sha1", oidHMACWithSHA1, sha1.New},
	{"sha224", asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 8}, sha256.New224},
	{"sha256", asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}, sha256.New},
	{"sha384", asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 10}, sha512.New384},
	{"sha512", asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 11}, sha512.New},
}

// Ciphers of PBES2. written marks those that new files may use.
var ciphers = []struct {
	name    string
	oid     asn1.ObjectIdentifier
	key     int
	gcm     bool
	written bool
}{
	{"aes-128-cbc", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}, 16, false, true},
	{"aes-192-cbc", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 22}, 24, false, true},
	{"aes-256-cbc", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}, 32, false, true},
	{"aes-128-gcm", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 6}, 16, true, true},
	{"aes-192-gcm", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 26}, 24, true, true},
	{"aes-256-gcm", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 46}, 32, true, true},
	{"des-ede3-cbc", oidDESEDE3CBC, 24, false, false},
}

type wrongPassphrase struct{}

func (wrongPassphrase) Error() string {
	return "onecrypto: wrong passphrase or damaged data"
}

func (wrongPassphrase) Is(target error) bool {
	return target == errs.ErrPassphrase || target == errs.ErrTampered
}

// ErrDecrypt is the one error of every failed password-based decryption or
// integrity check: a wrong passphrase and altered data cannot be told apart.
var ErrDecrypt error = wrongPassphrase{}

func malformed() error {
	return errs.New(errs.ErrFormat, "onecrypto: malformed password-based encryption parameters")
}

func unsupported(what string) error {
	return errs.New(errs.ErrUnsupported, "onecrypto: unsupported "+what)
}

// Password is the password of one file.
type Password struct {
	// UTF8 is the password, which PBES2 takes as it is (RFC 8018 3).
	UTF8 []byte
	// BMP, when not nil, is the one encoding to give the PKCS #12 schemes.
	BMP []byte
}

// Decrypt decrypts ciphertext under the password-based scheme alg. plain
// reports whether a candidate plaintext is well formed; CBC has no integrity
// check, so a plaintext it refuses is reported like a wrong password.
func Decrypt(m *Meter, alg pkix.AlgorithmIdentifier, ciphertext []byte, pw Password, plain func([]byte) bool) ([]byte, error) {
	switch id := alg.Algorithm; {
	case id.Equal(OIDPBES2):
		return decryptPBES2(m, alg.Parameters, ciphertext, pw.UTF8, plain)
	case id.Equal(oidPBEWithMD5AndDES):
		m.Flag(policy.MD5)
		m.Flag(policy.DES)
		return decryptPBES1(m, md5.New, alg.Parameters, ciphertext, pw.UTF8, plain)
	case id.Equal(oidPBEWithSHA1AndDES):
		m.Flag(policy.SHA1)
		m.Flag(policy.DES)
		return decryptPBES1(m, sha1.New, alg.Parameters, ciphertext, pw.UTF8, plain)
	case id.Equal(oidP12With3KeyDES):
		m.Flag(policy.SHA1)
		m.Flag(policy.TripleDESCBC)
		return decryptP12(m, 24, tripleDES, alg.Parameters, ciphertext, pw, plain)
	case id.Equal(oidP12With2KeyDES):
		m.Flag(policy.SHA1)
		m.Flag(policy.TripleDESCBC)
		return decryptP12(m, 16, tripleDES, alg.Parameters, ciphertext, pw, plain)
	case id.Equal(oidP12With128BitRC2):
		m.Flag(policy.SHA1)
		m.Flag(policy.RC2CBC)
		return decryptP12(m, 16, rc2, alg.Parameters, ciphertext, pw, plain)
	case id.Equal(oidP12With40BitRC2):
		m.Flag(policy.SHA1)
		m.Flag(policy.RC2CBC)
		return decryptP12(m, 5, rc2, alg.Parameters, ciphertext, pw, plain)
	}
	// The RC4 schemes are not read; they would be added here.
	return nil, unsupported("encryption scheme " + alg.Algorithm.String())
}

// fields returns the children of a SEQUENCE given by its encoding.
func fields(m *Meter, data []byte) ([]der.Element, error) {
	e, err := m.options().Decode(data)
	if err != nil {
		return nil, malformed()
	}
	return sequence(e)
}

func (m *Meter) options() der.Options {
	return der.Options{MaxDepth: m.Limits.MaxDepth, MaxElements: m.Limits.MaxElements}
}

func sequence(e der.Element) ([]der.Element, error) {
	if !e.IsUniversal(der.TagSequence) {
		return nil, malformed()
	}
	f, err := e.Children()
	if err != nil {
		return nil, malformed()
	}
	return f, nil
}

// count reads a positive INTEGER. One too large to hold is over any limit.
func count(e der.Element) (int64, error) {
	if !e.IsUniversal(der.TagInteger) || len(e.Content) == 0 || e.Content[0]&0x80 != 0 {
		return 0, malformed()
	}
	if len(e.Content) > 8 {
		return 0, limit("cost parameter")
	}
	v, err := e.Int64()
	if err != nil || v < 1 {
		return 0, malformed()
	}
	return v, nil
}

func octets(e der.Element) ([]byte, error) {
	if !e.IsUniversal(der.TagOctetString) {
		return nil, malformed()
	}
	b, err := e.OctetString()
	if err != nil {
		return nil, malformed()
	}
	return b, nil
}

// PBKDF2 are the parameters of RFC 8018 A.2.
type PBKDF2 struct {
	Salt       []byte
	Iterations int64
	// KeyLength is 0 when the parameters do not state it.
	KeyLength int
	Hash      func() hash.Hash
}

// ParsePBKDF2 reads PBKDF2-params and charges their cost to m.
func ParsePBKDF2(m *Meter, params []byte) (PBKDF2, error) {
	p := PBKDF2{Hash: sha1.New}
	f, err := fields(m, params)
	if err != nil || len(f) < 2 || len(f) > 4 {
		return p, malformed()
	}
	if p.Salt, err = octets(f[0]); err != nil {
		return p, err
	}
	if p.Iterations, err = count(f[1]); err != nil {
		return p, err
	}
	f = f[2:]
	if len(f) > 0 && f[0].IsUniversal(der.TagInteger) {
		n, err := count(f[0])
		if err != nil || n > 1024 {
			return p, malformed()
		}
		p.KeyLength, f = int(n), f[1:]
	}
	if len(f) > 0 {
		a, err := pkix.ParseAlgorithmIdentifier(f[0])
		if err != nil || !a.HasNullOrNoParameters() || len(f) > 1 {
			return p, malformed()
		}
		if p.Hash = prfHash(a.Algorithm); p.Hash == nil {
			return p, unsupported("PBKDF2 function " + a.Algorithm.String())
		}
		if a.Algorithm.Equal(oidHMACWithSHA1) {
			m.Flag(policy.SHA1)
		}
	} else {
		m.Flag(policy.SHA1) // the default function
	}
	if err := m.Salt(p.Salt); err != nil {
		return p, err
	}
	return p, m.Iterations(p.Iterations)
}

func prfHash(oid asn1.ObjectIdentifier) func() hash.Hash {
	for _, f := range prfs {
		if f.oid.Equal(oid) {
			return f.newHash
		}
	}
	return nil
}

// Key derives n bytes from password.
func (p PBKDF2) Key(password []byte, n int) ([]byte, error) {
	k, err := pbkdf2.Key(p.Hash, string(password), p.Salt, int(p.Iterations), n)
	if err != nil {
		return nil, errs.Wrap(errs.ErrPolicy, "onecrypto: PBKDF2", err)
	}
	return k, nil
}

func decryptPBES2(m *Meter, params, ciphertext, password []byte, plain func([]byte) bool) ([]byte, error) {
	f, err := fields(m, params)
	if err != nil || len(f) != 2 {
		return nil, malformed()
	}
	kdf, err := pkix.ParseAlgorithmIdentifier(f[0])
	if err != nil {
		return nil, malformed()
	}
	enc, err := pkix.ParseAlgorithmIdentifier(f[1])
	if err != nil {
		return nil, malformed()
	}
	i := 0
	for i < len(ciphers) && !ciphers[i].oid.Equal(enc.Algorithm) {
		i++
	}
	if i == len(ciphers) {
		return nil, unsupported("cipher " + enc.Algorithm.String())
	}
	c := ciphers[i]
	if c.oid.Equal(oidDESEDE3CBC) {
		m.Flag(policy.TripleDESCBC)
	}

	// The cipher parameters are checked before the costly derivation.
	var iv []byte
	tagLen := 0
	if c.gcm {
		g, err := fields(m, enc.Parameters)
		if err != nil || len(g) < 1 || len(g) > 2 {
			return nil, malformed()
		}
		if iv, err = octets(g[0]); err != nil || len(iv) == 0 || len(iv) > 128 {
			return nil, malformed()
		}
		tagLen = 12 // RFC 5084 3.2: the default.
		if len(g) == 2 {
			n, err := count(g[1])
			if err != nil || n < 12 || n > 16 {
				return nil, malformed()
			}
			tagLen = int(n)
		}
		if len(iv) != 12 && tagLen != 16 {
			return nil, unsupported("GCM nonce and tag length")
		}
	} else {
		e, err := m.options().Decode(enc.Parameters)
		if err != nil {
			return nil, malformed()
		}
		bs := aes.BlockSize
		if c.oid.Equal(oidDESEDE3CBC) {
			bs = des.BlockSize
		}
		if iv, err = octets(e); err != nil || len(iv) != bs {
			return nil, malformed()
		}
	}

	var key []byte
	switch {
	case kdf.Algorithm.Equal(OIDPBKDF2):
		p, err := ParsePBKDF2(m, kdf.Parameters)
		if err != nil {
			return nil, err
		}
		if p.KeyLength != 0 && p.KeyLength != c.key {
			return nil, malformed()
		}
		if key, err = p.Key(password, c.key); err != nil {
			return nil, err
		}
	case kdf.Algorithm.Equal(oidScrypt):
		if key, err = scryptKey(m, kdf.Parameters, password, c.key); err != nil {
			return nil, err
		}
	default:
		return nil, unsupported("key derivation " + kdf.Algorithm.String())
	}
	defer clear(key)

	var block cipher.Block
	if c.oid.Equal(oidDESEDE3CBC) {
		block, err = des.NewTripleDESCipher(key)
	} else {
		block, err = aes.NewCipher(key)
	}
	if err != nil {
		return nil, errs.Wrap(errs.ErrPolicy, "onecrypto: cipher not available", err)
	}
	if !c.gcm {
		return decryptCBC(cipher.NewCBCDecrypter(block, iv), ciphertext, plain)
	}
	var aead cipher.AEAD
	if len(iv) == 12 {
		aead, err = cipher.NewGCMWithTagSize(block, tagLen)
	} else {
		aead, err = cipher.NewGCMWithNonceSize(block, len(iv))
	}
	if err != nil {
		return nil, errs.Wrap(errs.ErrPolicy, "onecrypto: GCM not available", err)
	}
	out, err := aead.Open(nil, iv, ciphertext, nil)
	if err != nil || !plain(out) {
		return nil, ErrDecrypt
	}
	return out, nil
}

// scryptKey reads scrypt-params (RFC 7914 7) and derives.
func scryptKey(m *Meter, params, password []byte, n int) ([]byte, error) {
	f, err := fields(m, params)
	if err != nil || len(f) < 4 || len(f) > 5 {
		return nil, malformed()
	}
	salt, err := octets(f[0])
	if err != nil {
		return nil, err
	}
	var v [3]int64
	for i := range v {
		if v[i], err = count(f[i+1]); err != nil {
			return nil, err
		}
	}
	if len(f) == 5 {
		if l, err := count(f[4]); err != nil || l != int64(n) {
			return nil, malformed()
		}
	}
	if err := m.Salt(salt); err != nil {
		return nil, err
	}
	if err := m.scryptWork(v[0], v[1], v[2]); err != nil {
		return nil, err
	}
	return m.scrypt(password, salt, v[0], v[1], v[2], n)
}

func (m *Meter) scrypt(password, salt []byte, N, r, p int64, n int) ([]byte, error) {
	const maxInt = int64(^uint(0) >> 1)
	if N > maxInt || r > maxInt || p > maxInt {
		return nil, limit("scrypt parameter")
	}
	l := scrypt.Limits{
		MaxMemory: uint32(min(max(m.Limits.MaxKDFMemory/1024, 1), 1<<32-1)),
		MaxWork:   uint64(m.Limits.MaxScryptWork),
	}
	return l.Key(password, salt, scrypt.Params{N: int(N), R: int(r), P: int(p)}, n)
}

// decryptPBES1 is RFC 8018 6.1 with DES.
func decryptPBES1(m *Meter, newHash func() hash.Hash, params, ciphertext, password []byte, plain func([]byte) bool) ([]byte, error) {
	salt, iterations, err := saltAndCount(m, params)
	if err != nil || len(salt) != 8 {
		return nil, orMalformed(err)
	}
	h := newHash()
	h.Write(password)
	h.Write(salt)
	dk := h.Sum(nil)
	for i := int64(1); i < iterations; i++ {
		h.Reset()
		h.Write(dk)
		dk = h.Sum(dk[:0])
	}
	defer clear(dk)
	block, err := des.NewCipher(dk[:8])
	if err != nil {
		return nil, errs.Wrap(errs.ErrPolicy, "onecrypto: DES not available", err)
	}
	return decryptCBC(cipher.NewCBCDecrypter(block, dk[8:16]), ciphertext, plain)
}

func orMalformed(err error) error {
	if err != nil {
		return err
	}
	return malformed()
}

// saltAndCount reads SEQUENCE { salt, iterations } and charges the cost.
func saltAndCount(m *Meter, params []byte) ([]byte, int64, error) {
	f, err := fields(m, params)
	if err != nil || len(f) != 2 {
		return nil, 0, malformed()
	}
	salt, err := octets(f[0])
	if err != nil {
		return nil, 0, err
	}
	n, err := count(f[1])
	if err != nil {
		return nil, 0, err
	}
	if err := m.Salt(salt); err != nil {
		return nil, 0, err
	}
	return salt, n, m.Iterations(n)
}

// tripleDES is CBC decryption with a key of 24 bytes, or of 16 for two-key
// triple DES.
func tripleDES(key, iv []byte) (cipher.BlockMode, error) {
	var k [24]byte
	defer clear(k[:])
	if len(key) == 16 {
		copy(k[copy(k[:], key):], key)
	} else {
		copy(k[:], key)
	}
	block, err := des.NewTripleDESCipher(k[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewCBCDecrypter(block, iv), nil
}

// rc2 is CBC decryption for reading old files. The schemes of RFC 7292 C limit
// the strength of the key to its length.
func rc2(key, iv []byte) (cipher.BlockMode, error) {
	c, err := legacy.NewRC2(key, 8*len(key))
	if err != nil {
		return nil, err
	}
	return legacy.NewCBCDecrypter(c, iv)
}

// decryptP12 is the block cipher schemes of RFC 7292 C.
func decryptP12(m *Meter, keyLen int, newMode func(key, iv []byte) (cipher.BlockMode, error), params, ciphertext []byte, pw Password, plain func([]byte) bool) ([]byte, error) {
	salt, iterations, err := saltAndCount(m, params)
	if err != nil {
		return nil, err
	}
	candidates := [][]byte{pw.BMP}
	if pw.BMP == nil {
		if candidates, err = BMPPasswords(pw.UTF8); err != nil {
			return nil, err
		}
	}
	for _, bmp := range candidates {
		key := P12Derive(sha1.New, bmp, salt, P12Key, iterations, keyLen)
		iv := P12Derive(sha1.New, bmp, salt, P12IV, iterations, des.BlockSize)
		mode, err := newMode(key, iv)
		clear(key)
		if err != nil {
			return nil, errs.Wrap(errs.ErrPolicy, "onecrypto: cipher not available", err)
		}
		if out, err := decryptCBC(mode, ciphertext, plain); err != ErrDecrypt {
			return out, err
		}
	}
	return nil, ErrDecrypt
}

// decryptCBC decrypts and removes the padding of RFC 8018 6.1.1, looking at
// the padding in constant time.
func decryptCBC(mode cipher.BlockMode, ciphertext []byte, plain func([]byte) bool) ([]byte, error) {
	bs := mode.BlockSize()
	if len(ciphertext) == 0 || len(ciphertext)%bs != 0 {
		return nil, ErrDecrypt
	}
	out := make([]byte, len(ciphertext))
	mode.CryptBlocks(out, ciphertext)
	n, ok := unpad(out, bs)
	if ok != 1 || !plain(out[:n]) {
		clear(out)
		return nil, ErrDecrypt
	}
	return out[:n], nil
}

// unpad returns the length of b without its padding, and 1 if the padding is
// right. b holds at least one block.
func unpad(b []byte, bs int) (n, ok int) {
	pad := int(b[len(b)-1])
	ok = subtle.ConstantTimeLessOrEq(1, pad) & subtle.ConstantTimeLessOrEq(pad, bs)
	for i := 1; i <= bs; i++ {
		inPad := subtle.ConstantTimeLessOrEq(i, pad)
		same := subtle.ConstantTimeByteEq(b[len(b)-i], byte(pad))
		ok &= same | (inPad ^ 1)
	}
	return len(b) - subtle.ConstantTimeSelect(ok, pad, 0), ok
}

// Params says how to encrypt. Zero fields take the defaults: AES-256-CBC and
// PBKDF2 with HMAC-SHA-256.
type Params struct {
	Cipher     string
	Scrypt     bool
	PRF        string
	Iterations int
	SaltLength int
	N, R, P    int
}

// The defaults of new data.
const (
	DefaultIterations = 600_000
	defaultSaltLength = 16
)

// Encrypt encrypts plaintext under PBES2 and returns the complete encoding of
// the AlgorithmIdentifier and the ciphertext.
func Encrypt(params Params, password, plaintext []byte) (algorithm, ciphertext []byte, err error) {
	bad := func(what string) ([]byte, []byte, error) {
		return nil, nil, unsupported(what)
	}
	if params.Cipher == "" {
		params.Cipher = "aes-256-cbc"
	}
	i := 0
	for i < len(ciphers) && ciphers[i].name != params.Cipher {
		i++
	}
	if i == len(ciphers) || !ciphers[i].written {
		return bad("cipher for new data: " + params.Cipher)
	}
	c := ciphers[i]
	if params.SaltLength == 0 {
		params.SaltLength = defaultSaltLength
	}
	if params.SaltLength < 8 || params.SaltLength > 1024 {
		return nil, nil, errs.New(errs.ErrPolicy, "onecrypto: salt length must be 8 to 1024 bytes")
	}
	salt := make([]byte, params.SaltLength)
	rand.Read(salt)

	var key []byte
	var kdf der.Builder
	if params.Scrypt {
		if params.N == 0 {
			params.N = 1 << 17
		}
		if params.R == 0 {
			params.R = 8
		}
		if params.P == 0 {
			params.P = 1
		}
		key, err = scrypt.Key(password, salt, scrypt.Params{N: params.N, R: params.R, P: params.P}, c.key)
		if err != nil {
			return nil, nil, err
		}
		kdf.Sequence(func(b *der.Builder) {
			b.OID(oidScrypt)
			b.Sequence(func(b *der.Builder) {
				b.OctetString(salt)
				b.Int64(int64(params.N))
				b.Int64(int64(params.R))
				b.Int64(int64(params.P))
			})
		})
	} else {
		if params.PRF == "" {
			params.PRF = "sha256"
		}
		if params.Iterations == 0 {
			params.Iterations = DefaultIterations
		}
		if params.Iterations < 1000 {
			return nil, nil, errs.New(errs.ErrPolicy, "onecrypto: fewer than 1000 iterations")
		}
		j := 0
		for j < len(prfs) && prfs[j].name != params.PRF {
			j++
		}
		if j == len(prfs) {
			return bad("PBKDF2 function: " + params.PRF)
		}
		prf := prfs[j]
		p := PBKDF2{Salt: salt, Iterations: int64(params.Iterations), Hash: prf.newHash}
		if key, err = p.Key(password, c.key); err != nil {
			return nil, nil, err
		}
		kdf.Sequence(func(b *der.Builder) {
			b.OID(OIDPBKDF2)
			b.Sequence(func(b *der.Builder) {
				b.OctetString(salt)
				b.Int64(p.Iterations)
				// DER leaves out a value equal to its default.
				if !prf.oid.Equal(oidHMACWithSHA1) {
					b.Sequence(func(b *der.Builder) { b.OID(prf.oid); b.Null() })
				}
			})
		})
	}
	defer clear(key)
	kdfBytes, err := kdf.Bytes()
	if err != nil {
		return nil, nil, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, errs.Wrap(errs.ErrPolicy, "onecrypto: AES not available", err)
	}
	var iv []byte
	if c.gcm {
		aead, err := cipher.NewGCMWithRandomNonce(block)
		if err != nil {
			return nil, nil, errs.Wrap(errs.ErrPolicy, "onecrypto: GCM not available", err)
		}
		sealed := aead.Seal(nil, nil, plaintext, nil)
		iv, ciphertext = sealed[:12], sealed[12:]
	} else {
		iv = make([]byte, aes.BlockSize)
		rand.Read(iv)
		pad := aes.BlockSize - len(plaintext)%aes.BlockSize
		ciphertext = make([]byte, len(plaintext)+pad)
		copy(ciphertext, plaintext)
		for i := len(plaintext); i < len(ciphertext); i++ {
			ciphertext[i] = byte(pad)
		}
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, ciphertext)
	}
	var out der.Builder
	out.Sequence(func(b *der.Builder) {
		b.OID(OIDPBES2)
		b.Sequence(func(b *der.Builder) {
			b.Raw(kdfBytes)
			b.Sequence(func(b *der.Builder) {
				b.OID(c.oid)
				if c.gcm {
					b.Sequence(func(b *der.Builder) { b.OctetString(iv); b.Int64(16) })
				} else {
					b.OctetString(iv)
				}
			})
		})
	})
	algorithm, err = out.Bytes()
	return algorithm, ciphertext, err
}

// EncryptedKey splits an EncryptedPrivateKeyInfo (RFC 5958 3), DER or BER,
// into its algorithm and ciphertext.
func EncryptedKey(data []byte, limits policy.Limits) (pkix.AlgorithmIdentifier, []byte, error) {
	var alg pkix.AlgorithmIdentifier
	f, err := fields(NewMeter(limits), data)
	if err != nil || len(f) != 2 {
		return alg, nil, malformed()
	}
	if alg, err = pkix.ParseAlgorithmIdentifier(f[0]); err != nil {
		return alg, nil, malformed()
	}
	ct, err := octets(f[1])
	return alg, ct, err
}
