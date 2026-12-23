//go:build darwin && arm64 && !ios

package hwkeys

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"recursiveai.org/go/onecrypto/hwkeys/internal/seckey"
)

func checkDarwinOptions(o *OSKeyOptions) error {
	if o.LocalMachine || o.Store != "" || o.Provider != "" {
		return unsupportedOS("certificate stores and providers are a Windows notion")
	}
	// A relative name would be looked for among the user's own keychains.
	if o.Keychain != "" && (!filepath.IsAbs(o.Keychain) || strings.ContainsRune(o.Keychain, 0)) {
		return fail(Argument, "a keychain is named by an absolute path")
	}
	return nil
}

func osCertificates(o *OSKeyOptions) ([][]byte, error) {
	if err := checkDarwinOptions(o); err != nil {
		return nil, err
	}
	var raw [][]byte
	err := seckey.Run(false, func() (err error) {
		raw, err = seckey.ListCertificates(o.Keychain, maxObjects, maxTotal)
		return err
	})
	if errors.Is(err, seckey.ErrTooMany) {
		return nil, fail(Limit, "the keychains hold more than is read")
	}
	if err != nil {
		return nil, darwinError(err)
	}
	return raw, nil
}

func findOSKey(cert *x509.Certificate, o *OSKeyOptions) (OSKey, error) {
	if err := checkDarwinOptions(o); err != nil {
		return nil, err
	}
	var ref seckey.Ref
	err := seckey.Run(o.AllowPrompt, func() (err error) {
		ref, err = seckey.FindKey(cert.Raw, o.Keychain)
		return err
	})
	if err != nil {
		return nil, darwinError(err)
	}
	return newOSKey(cert.PublicKey, &secBackend{ref: ref, public: cert.PublicKey, allow: o.AllowPrompt}, o)
}

func openCNGKey(string, *OSKeyOptions) (OSKey, error) {
	return nil, unsupportedOS("CNG keys exist on Windows only")
}

type secBackend struct {
	ref    seckey.Ref
	public crypto.PublicKey
	allow  bool
}

var secHashes = map[crypto.Hash]string{crypto.SHA1: "SHA1", crypto.SHA256: "SHA256",
	crypto.SHA384: "SHA384", crypto.SHA512: "SHA512"}

// algorithm returns the SecKeyOperationType and SecKeyAlgorithm of s, or "".
func algorithm(s osScheme) (int, string) {
	hash := secHashes[s.hash]
	switch s.padding {
	case osPKCS1v15:
		if hash != "" {
			return seckey.Sign, "kSecKeyAlgorithmRSASignatureDigestPKCS1v15" + hash
		}
	case osPSS:
		if hash != "" {
			return seckey.Sign, "kSecKeyAlgorithmRSASignatureDigestPSS" + hash
		}
	case osECDSA:
		if hash != "" {
			return seckey.Sign, "kSecKeyAlgorithmECDSASignatureDigestX962" + hash
		}
	case osRaw:
		return seckey.Decrypt, "kSecKeyAlgorithmRSAEncryptionRaw"
	case osDecryptPKCS1v15:
		return seckey.Decrypt, "kSecKeyAlgorithmRSAEncryptionPKCS1"
	case osOAEP:
		if hash != "" && s.hash == s.mgf {
			return seckey.Decrypt, "kSecKeyAlgorithmRSAEncryptionOAEP" + hash
		}
	case osECDH:
		return seckey.Exchange, "kSecKeyAlgorithmECDHKeyExchangeStandard"
	}
	return 0, ""
}

func (b *secBackend) supports(s osScheme) bool {
	operation, name := algorithm(s)
	if name == "" {
		return false
	}
	var ok bool
	err := seckey.Run(b.allow, func() error {
		ok = seckey.Supported(b.ref, operation, name)
		return nil
	})
	return err == nil && ok
}

// anySalt is false: the PSS algorithms of Security.framework fix the salt at
// the length of the hash.
func (b *secBackend) anySalt() bool { return false }

func (b *secBackend) run(f func(name string) ([]byte, error), s osScheme) ([]byte, error) {
	_, name := algorithm(s)
	var out []byte
	err := seckey.Run(b.allow, func() (err error) {
		out, err = f(name)
		return err
	})
	if err != nil {
		return nil, darwinError(err)
	}
	return out, nil
}

func (b *secBackend) sign(s osScheme, digest []byte) ([]byte, error) {
	return b.run(func(name string) ([]byte, error) { return seckey.SignDigest(b.ref, name, digest) }, s)
}

func (b *secBackend) decrypt(s osScheme, ciphertext []byte) ([]byte, error) {
	return b.run(func(name string) ([]byte, error) { return seckey.DecryptData(b.ref, name, ciphertext) }, s)
}

func (b *secBackend) agree(peer []byte) ([]byte, error) {
	peer = bytes.Clone(peer)
	return b.run(func(name string) ([]byte, error) { return seckey.Agree(b.ref, name, peer) }, osScheme{padding: osECDH})
}

func (b *secBackend) close() {
	seckey.Release(b.ref)
	b.ref = 0
}

var darwinStatus = map[int32]struct {
	name   string
	reason Reason
}{
	-25300: {"errSecItemNotFound", KeyNotFound},
	-25308: {"errSecInteractionNotAllowed", PromptRequired},
	-25293: {"errSecAuthFailed", BadPIN},
	-128:   {"errSecUserCanceled", Cancelled},
	-25294: {"errSecNoSuchKeychain", TokenAbsent},
	-25295: {"errSecInvalidKeychain", TokenAbsent},
	-4:     {"errSecUnimplemented", Algorithm},
	-50:    {"errSecParam", Algorithm},
}

// darwinError turns an error of the call layer into an *Error.
func darwinError(err error) error {
	var c *seckey.Error
	if !errors.As(err, &c) {
		return &Error{Reason: Unavailable, Err: fmt.Errorf("the system libraries cannot be used: %w", err)}
	}
	s, known := darwinStatus[c.Status]
	if !known {
		return &Error{Reason: Device, Function: c.Function, Code: uint64(uint32(c.Status)),
			Err: fmt.Errorf("status %d", c.Status)}
	}
	return &Error{Reason: s.reason, Function: c.Function, Code: uint64(uint32(c.Status)), Err: errors.New(s.name)}
}
