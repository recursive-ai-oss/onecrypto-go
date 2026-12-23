//go:build windows && (amd64 || arm64)

package hwkeys

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"slices"

	"recursiveai.org/go/onecrypto/hwkeys/internal/cng"
	"recursiveai.org/go/onecrypto/internal/sigcheck"
)

const defaultProvider = "Microsoft Software Key Storage Provider"

func checkWindowsOptions(o *OSKeyOptions) error {
	if o.Keychain != "" {
		return unsupportedOS("there are no keychain files on Windows")
	}
	return nil
}

func findOSKey(cert *x509.Certificate, o *OSKeyOptions) (OSKey, error) {
	if err := checkWindowsOptions(o); err != nil {
		return nil, err
	}
	store := o.Store
	if store == "" {
		store = "MY"
	}
	key, err := cng.FindCertificateKey(store, o.LocalMachine, cert.Raw, !o.AllowPrompt)
	if err != nil {
		return nil, windowsError(err)
	}
	b := &cngBackend{key: key, group: key.AlgorithmGroup(), public: cert.PublicKey, silent: !o.AllowPrompt}
	return newOSKey(cert.PublicKey, b, o)
}

func osCertificates(o *OSKeyOptions) ([][]byte, error) {
	if err := checkWindowsOptions(o); err != nil {
		return nil, err
	}
	store := o.Store
	if store == "" {
		store = "MY"
	}
	raw, err := cng.ListCertificates(store, o.LocalMachine, maxObjects, maxTotal)
	if errors.Is(err, cng.ErrTooMany) {
		return nil, fail(Limit, "the store holds more than is read")
	}
	if err != nil {
		return nil, windowsError(err)
	}
	return raw, nil
}

func openCNGKey(name string, o *OSKeyOptions) (OSKey, error) {
	if err := checkWindowsOptions(o); err != nil {
		return nil, err
	}
	provider := o.Provider
	if provider == "" {
		provider = defaultProvider
	}
	key, err := cng.OpenKey(provider, name, o.LocalMachine, !o.AllowPrompt)
	if err != nil {
		return nil, windowsError(err)
	}
	b := &cngBackend{key: key, group: key.AlgorithmGroup(), silent: !o.AllowPrompt}
	public, err := cngPublic(key, b.group)
	if err != nil {
		key.Close()
		return nil, err
	}
	b.public = public
	return newOSKey(public, b, o)
}

// cngPublic reads the public key of a BCRYPT_RSAKEY_BLOB or
// BCRYPT_ECCKEY_BLOB.
func cngPublic(key *cng.Key, group string) (crypto.PublicKey, error) {
	switch group {
	case "RSA":
		b, err := key.PublicBlob("RSAPUBLICBLOB")
		if err != nil {
			return nil, windowsError(err)
		}
		// Magic, BitLength, cbPublicExp, cbModulus, cbPrime1, cbPrime2.
		if len(b) < 24 || binary.LittleEndian.Uint32(b) != 0x31415352 {
			return nil, errOSKeyType
		}
		e, n := binary.LittleEndian.Uint32(b[8:]), binary.LittleEndian.Uint32(b[12:])
		if e == 0 || e > 4 || n == 0 || n > 2048 || len(b) != 24+int(e)+int(n) {
			return nil, errOSKeyType
		}
		exponent := 0
		for _, c := range b[24 : 24+e] {
			exponent = exponent<<8 | int(c)
		}
		if exponent < 3 || exponent > 1<<31-1 {
			return nil, errOSKeyType
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(b[24+e:]), E: exponent}, nil
	case "ECDSA", "ECDH":
		b, err := key.PublicBlob("ECCPUBLICBLOB")
		if err != nil {
			return nil, windowsError(err)
		}
		if len(b) < 8 {
			return nil, errOSKeyType
		}
		magic, n := binary.LittleEndian.Uint32(b), int(binary.LittleEndian.Uint32(b[4:]))
		for _, c := range nistCurves {
			if fieldSize(c.curve) != n || len(b) != 8+2*n || magic != eccMagic(c.curve.Params().BitSize, group) {
				continue
			}
			point := append([]byte{4}, b[8:]...)
			if _, err := c.ecdh.NewPublicKey(point); err != nil {
				return nil, errOSKeyType
			}
			return &ecdsa.PublicKey{Curve: c.curve, X: new(big.Int).SetBytes(point[1 : 1+n]),
				Y: new(big.Int).SetBytes(point[1+n:])}, nil
		}
	}
	return nil, errOSKeyType
}

// eccMagic is BCRYPT_ECDSA_PUBLIC_P*_MAGIC or BCRYPT_ECDH_PUBLIC_P*_MAGIC.
func eccMagic(bits int, group string) uint32 {
	magic := map[int]uint32{256: 0x314b4345, 384: 0x334b4345, 521: 0x354b4345}[bits]
	if group == "ECDSA" {
		magic = map[int]uint32{256: 0x31534345, 384: 0x33534345, 521: 0x35534345}[bits]
	}
	return magic
}

type cngBackend struct {
	key    *cng.Key
	group  string
	public crypto.PublicKey
	silent bool
}

var cngHashes = map[crypto.Hash]string{crypto.SHA1: "SHA1", crypto.SHA256: "SHA256",
	crypto.SHA384: "SHA384", crypto.SHA512: "SHA512"}

func (b *cngBackend) supports(s osScheme) bool {
	switch s.padding {
	case osPKCS1v15, osPSS, osRaw, osDecryptPKCS1v15:
		return b.group == "RSA"
	case osOAEP:
		// NCryptDecrypt takes one hash for both uses.
		return b.group == "RSA" && s.hash == s.mgf
	case osECDSA:
		return b.group == "ECDSA"
	case osECDH:
		return b.group == "ECDH"
	}
	return false
}

func (b *cngBackend) anySalt() bool { return true }

func (b *cngBackend) flags() uint32 {
	if b.silent {
		return cng.FlagSilent
	}
	return 0
}

func (b *cngBackend) sign(s osScheme, digest []byte) ([]byte, error) {
	flags, hash := b.flags(), ""
	switch s.padding {
	case osPKCS1v15:
		flags, hash = flags|cng.FlagPKCS1, cngHashes[s.hash]
	case osPSS:
		flags, hash = flags|cng.FlagPSS, cngHashes[s.hash]
	}
	sig, err := b.key.Sign(digest, flags, hash, s.salt)
	if err != nil {
		return nil, windowsError(err)
	}
	if s.padding != osECDSA {
		return sig, nil
	}
	if len(sig) == 0 || len(sig)%2 != 0 || len(sig) > 132 {
		return nil, errBadSignature
	}
	return sigcheck.DER(sig[:len(sig)/2], sig[len(sig)/2:]), nil
}

func (b *cngBackend) decrypt(s osScheme, ciphertext []byte) ([]byte, error) {
	flags, hash := b.flags(), ""
	switch s.padding {
	case osRaw:
		flags |= cng.FlagNoPadding
	case osDecryptPKCS1v15:
		flags |= cng.FlagPKCS1
	case osOAEP:
		flags, hash = flags|cng.FlagOAEP, cngHashes[s.hash]
	}
	out, err := b.key.Decrypt(ciphertext, flags, hash, len(ciphertext))
	if err != nil {
		return nil, windowsError(err)
	}
	return out, nil
}

func (b *cngBackend) agree(peer []byte) ([]byte, error) {
	public, ok := b.public.(*ecdsa.PublicKey)
	if !ok {
		return nil, errOSKeyType
	}
	n := fieldSize(public.Curve)
	blob := binary.LittleEndian.AppendUint32(nil, eccMagic(public.Curve.Params().BitSize, "ECDH"))
	blob = binary.LittleEndian.AppendUint32(blob, uint32(n))
	blob = append(blob, peer[1:]...)
	secret, err := b.key.Agree(blob, b.silent)
	if err != nil {
		return nil, windowsError(err)
	}
	if len(secret) != n {
		return nil, fail(Device, "a shared secret of the wrong length")
	}
	secret = bytes.Clone(secret)
	slices.Reverse(secret)
	return secret, nil
}

func (b *cngBackend) close() { b.key.Close() }

var windowsStatus = map[uint32]struct {
	name   string
	reason Reason
}{
	0x80090016: {"NTE_BAD_KEYSET", KeyNotFound},
	0x8009000d: {"NTE_NO_KEY", KeyNotFound},
	0x80090011: {"NTE_NOT_FOUND", KeyNotFound},
	0x80090015: {"NTE_BAD_PUBLIC_KEY", BadPublicKey},
	0x8009200b: {"CRYPT_E_NO_KEY_PROPERTY", KeyNotFound},
	0x80090022: {"NTE_SILENT_CONTEXT", PromptRequired},
	0x8010006e: {"SCARD_W_CANCELLED_BY_USER", Cancelled},
	0x8010006b: {"SCARD_W_WRONG_CHV", BadPIN},
	0x8010006c: {"SCARD_W_CHV_BLOCKED", PINLocked},
	0x80090008: {"NTE_BAD_ALGID", Algorithm},
	0x80090009: {"NTE_BAD_FLAGS", Algorithm},
	0x80090010: {"NTE_PERM", Algorithm},
	0x80090027: {"NTE_INVALID_PARAMETER", Algorithm},
	0x80090029: {"NTE_NOT_SUPPORTED", Algorithm},
}

// windowsError turns an error of the call layer into an *Error.
func windowsError(err error) error {
	if errors.Is(err, cng.ErrNoCertificate) {
		return fail(KeyNotFound, "the store holds no such certificate with a key")
	}
	var c *cng.Error
	if !errors.As(err, &c) {
		return &Error{Reason: Unavailable, Err: fmt.Errorf("the system libraries cannot be used: %w", err)}
	}
	s, known := windowsStatus[c.Status]
	if !known {
		return &Error{Reason: Device, Function: c.Function, Code: uint64(c.Status),
			Err: fmt.Errorf("status 0x%08x", c.Status)}
	}
	return &Error{Reason: s.reason, Function: c.Function, Code: uint64(c.Status), Err: errors.New(s.name)}
}
