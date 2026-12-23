package pkcs8

import (
	"bytes"
	"crypto"
	"encoding/pem"
	"slices"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/pbe"
	"recursiveai.org/go/onecrypto/internal/pemutil"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/scrypt"
)

// Cipher names the cipher of a new encrypted key.
type Cipher string

// The ciphers new keys can be encrypted with.
const (
	AES128CBC Cipher = "aes-128-cbc"
	AES192CBC Cipher = "aes-192-cbc"
	AES256CBC Cipher = "aes-256-cbc"
	AES128GCM Cipher = "aes-128-gcm"
	AES192GCM Cipher = "aes-192-gcm"
	AES256GCM Cipher = "aes-256-gcm"
)

// EncryptOptions says how to encrypt a private key. A nil pointer, and each
// zero field, mean the default.
type EncryptOptions struct {
	// Cipher defaults to AES256CBC, which the most software reads.
	Cipher Cipher
	// Scrypt, when set, derives the key with scrypt and these parameters
	// instead of PBKDF2. Zero fields of it default to N = 1<<17, R = 8, P = 1.
	Scrypt *scrypt.Params
	// PRF is the hash of the PBKDF2 HMAC: SHA-256 by default.
	PRF crypto.Hash
	// Iterations is the PBKDF2 iteration count: 600000 by default, at least
	// 1000.
	Iterations int
	// SaltLength is 16 bytes by default, at least 8.
	SaltLength int
}

var prfNames = map[crypto.Hash]string{
	0: "", crypto.SHA1: "sha1", crypto.SHA224: "sha224", crypto.SHA256: "sha256",
	crypto.SHA384: "sha384", crypto.SHA512: "sha512",
}

// Encrypt encrypts an encoded PrivateKeyInfo under PBES2 (RFC 8018 6.2) and
// returns an EncryptedPrivateKeyInfo. The password is taken as it is, which
// for text means UTF-8. A nil password is refused with an error matching
// onecrypto.ErrPassphrase; an empty one is allowed and protects nothing.
func Encrypt(privateKeyInfo, password []byte, opts *EncryptOptions) ([]byte, error) {
	if password == nil {
		return nil, errs.New(errs.ErrPassphrase, "pkcs8: no passphrase was given")
	}
	var o EncryptOptions
	if opts != nil {
		o = *opts
	}
	if _, err := Parse(privateKeyInfo, policy.Limits{}); err != nil {
		return nil, err
	}
	prf, ok := prfNames[o.PRF]
	if !ok {
		return nil, unusable("PBKDF2 hash")
	}
	p := pbe.Params{Cipher: string(o.Cipher), PRF: prf, Iterations: o.Iterations, SaltLength: o.SaltLength}
	if o.Scrypt != nil {
		p.Scrypt, p.N, p.R, p.P = true, o.Scrypt.N, o.Scrypt.R, o.Scrypt.P
	}
	alg, ct, err := pbe.Encrypt(p, password, privateKeyInfo)
	if err != nil {
		return nil, err
	}
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.Raw(alg)
		b.OctetString(ct)
	})
	out, err := b.Bytes()
	if err != nil {
		return nil, errs.Wrap(errs.ErrFormat, "pkcs8: cannot encode the key", err)
	}
	return out, nil
}

// IsEncrypted reports whether data is shaped like an EncryptedPrivateKeyInfo
// rather than a PrivateKeyInfo.
func IsEncrypted(data []byte) bool {
	e, err := der.Options{}.Decode(data)
	if err != nil {
		return false
	}
	f, err := sequence(e)
	return err == nil && len(f) == 2 && f[0].IsUniversal(der.TagSequence) && f[1].IsUniversal(der.TagOctetString)
}

// Decrypt reads an EncryptedPrivateKeyInfo, DER or BER. It reads PBES2 with
// PBKDF2 or scrypt and AES-CBC, AES-GCM or triple DES, the triple DES and RC2
// schemes of PKCS #12 and the DES schemes of PKCS #5 version 1.5. The RC4
// schemes are not read. RC2 and DES are for reading old files only.
//
// A nil password means that there is none, which fails; an empty one is a
// password. A wrong password and altered data give the same error, which
// matches both onecrypto.ErrPassphrase and onecrypto.ErrTampered. Key
// derivation is bounded by MaxPBKDF2Iterations, MaxScryptWork, MaxKDFMemory
// and MaxSaltSize of limits before it starts.
// A zero limits means the default limits.
func Decrypt(data, password []byte, limits policy.Limits) (*PrivateKeyInfo, error) {
	return options{Limits: limits}.decrypt(data, password)
}

func (o options) decrypt(data, password []byte) (*PrivateKeyInfo, error) {
	if _, err := o.decode(data); err != nil {
		return nil, err
	}
	l := o.limits()
	alg, ct, err := pbe.EncryptedKey(data, l)
	if err != nil {
		return nil, err
	}
	if password == nil {
		return nil, errNoPassword
	}
	var key *PrivateKeyInfo
	meter := pbe.NewMeter(o.Limits)
	out, err := pbe.Decrypt(meter, alg, ct, pbe.Password{UTF8: password}, func(p []byte) bool {
		key, err = o.parse(p)
		return err == nil
	})
	clear(out)
	if err != nil {
		return nil, err
	}
	key.Warnings = meter.Warnings
	return key, nil
}

var errNoPassword = errs.New(errs.ErrPassphrase, "pkcs8: the key is encrypted and no passphrase was given")

// isPrivateKeyLabel reports whether ParsePEM reads blocks of this type.
func isPrivateKeyLabel(label string) bool {
	return slices.Contains([]string{"PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY"}, label)
}

// ParsePEM reads the first private key block of PEM data: "PRIVATE KEY",
// "ENCRYPTED PRIVATE KEY", or "RSA PRIVATE KEY", "EC PRIVATE KEY" and "DSA
// PRIVATE KEY", the last three also with the DEK-Info encryption of older
// OpenSSL files. Other blocks are passed over. The password is used only if
// the key is encrypted, and is treated as by [Decrypt].
//
// DEK-Info encryption derives its key with one round of MD5 and has no
// integrity check. It is read and never written.
// A zero limits means the default limits.
func ParsePEM(data, password []byte, limits policy.Limits) (*PrivateKeyInfo, error) {
	return options{Limits: limits}.parsePEM(data, password)
}

func (o options) parsePEM(data, password []byte) (*PrivateKeyInfo, error) {
	if int64(len(data)) > o.limits().MaxContentSize {
		return nil, errs.New(errs.ErrLimit, "pkcs8: input too large")
	}
	for {
		block, rest, err := pemutil.Next(data)
		if err != nil {
			return nil, err
		}
		if block == nil {
			return nil, malformed("PEM: no private key block")
		}
		if isPrivateKeyLabel(block.Type) {
			return o.parseBlock(block, password)
		}
		data = rest
	}
}

// ParseBlock reads one PEM block holding a private key: PKCS #8, encrypted or
// not, or the older RSA, EC and DSA forms. A zero limits means the default
// limits.
func ParseBlock(block *pem.Block, password []byte, limits policy.Limits) (*PrivateKeyInfo, error) {
	return options{Limits: limits}.parseBlock(block, password)
}

func (o options) parseBlock(block *pem.Block, password []byte) (*PrivateKeyInfo, error) {
	var convert func([]byte) (*PrivateKeyInfo, error)
	switch block.Type {
	case "PRIVATE KEY":
		convert = o.parse
	case "ENCRYPTED PRIVATE KEY":
		return o.decrypt(block.Bytes, password)
	case "RSA PRIVATE KEY":
		convert = o.fromPKCS1
	case "EC PRIVATE KEY":
		convert = o.fromSEC1
	case "DSA PRIVATE KEY":
		convert = o.fromDSA
	default:
		return nil, unusable("PEM block type")
	}
	dek, encrypted := block.Headers["DEK-Info"]
	if !encrypted {
		// RFC 1421 4.6.1.1: a block that says it is encrypted is not read as
		// if it were not.
		if bytes.Contains([]byte(block.Headers["Proc-Type"]), []byte("ENCRYPTED")) {
			return nil, malformed("PEM: encrypted block without DEK-Info")
		}
		return convert(block.Bytes)
	}
	if password == nil {
		return nil, errNoPassword
	}
	var key *PrivateKeyInfo
	meter := pbe.NewMeter(o.Limits)
	out, err := pbe.DecryptPEM(meter, dek, block.Bytes, password, func(p []byte) bool {
		var err error
		key, err = convert(p)
		return err == nil
	})
	clear(out)
	if err != nil {
		return nil, err
	}
	key.Warnings = meter.Warnings
	return key, nil
}
