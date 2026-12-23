//go:build windows && (amd64 || arm64)

// Package cng calls the parts of crypt32.dll and ncrypt.dll that find a
// certificate's key and use it. Errors are *Error; handles are released by the
// caller.
package cng

import (
	"bytes"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"syscall"
	"unicode/utf16"

	"recursiveai.org/go/onecrypto/hwkeys/internal/ffi"
	"recursiveai.org/go/onecrypto/hwkeys/internal/mem"
)

// Error is a failed call. Status is its SECURITY_STATUS or GetLastError value.
type Error struct {
	Function string
	Status   uint32
}

func (e *Error) Error() string { return fmt.Sprintf("%s: status 0x%08x", e.Function, e.Status) }

// Flags of CNG and CryptoAPI.
const (
	FlagNoPadding = 0x1
	FlagPKCS1     = 0x2
	FlagOAEP      = 0x4
	FlagPSS       = 0x8
	FlagSilent    = 0x40 // NCRYPT_SILENT_FLAG
	flagMachine   = 0x20 // NCRYPT_MACHINE_KEY_FLAG

	// maxOutput bounds what a provider may answer with.
	maxOutput = 1 << 16
)

var api struct {
	once sync.Once
	err  error

	openProvider, openKey, getProperty, exportKey, importKey, signHash, decrypt,
	secretAgreement, deriveKey, freeObject uintptr
	openStore, findCertificate, acquireKey, freeCertificate, closeStore uintptr
	enumCertificates, certificateProperty                               uintptr
}

// load takes both libraries from the system directory, so that no library of
// the same name elsewhere on the search path is run.
func load() error {
	api.once.Do(func() {
		kernel, err := ffi.Open("kernel32.dll")
		if err != nil {
			api.err = err
			return
		}
		systemDirectory, err := ffi.Sym(kernel, "GetSystemDirectoryW")
		if err != nil {
			api.err = err
			return
		}
		var pins mem.Pins
		defer pins.Free()
		buf, at := pins.Alloc(2 * 512)
		n := uint32(ffi.Call(systemDirectory, at, 512))
		if n == 0 || n >= 512 {
			api.err = errors.New("cng: no system directory")
			return
		}
		dir := make([]uint16, n)
		for i := range dir {
			dir[i] = binary.LittleEndian.Uint16(buf[2*i:])
		}
		bind := func(library string, names map[string]*uintptr) {
			if api.err != nil {
				return
			}
			h, err := ffi.Open(string(utf16.Decode(dir)) + `\` + library)
			if err != nil {
				api.err = err
				return
			}
			for name, fn := range names {
				if *fn, err = ffi.Sym(h, name); err != nil {
					api.err = err
					return
				}
			}
		}
		bind("ncrypt.dll", map[string]*uintptr{
			"NCryptOpenStorageProvider": &api.openProvider, "NCryptOpenKey": &api.openKey,
			"NCryptGetProperty": &api.getProperty, "NCryptExportKey": &api.exportKey,
			"NCryptImportKey": &api.importKey, "NCryptSignHash": &api.signHash, "NCryptDecrypt": &api.decrypt,
			"NCryptSecretAgreement": &api.secretAgreement, "NCryptDeriveKey": &api.deriveKey,
			"NCryptFreeObject": &api.freeObject,
		})
		bind("crypt32.dll", map[string]*uintptr{
			"CertOpenStore": &api.openStore, "CertFindCertificateInStore": &api.findCertificate,
			"CertEnumCertificatesInStore":       &api.enumCertificates,
			"CertGetCertificateContextProperty": &api.certificateProperty,
			"CryptAcquireCertificatePrivateKey": &api.acquireKey,
			"CertFreeCertificateContext":        &api.freeCertificate, "CertCloseStore": &api.closeStore,
		})
	})
	return api.err
}

// status calls a function that returns a SECURITY_STATUS.
func status(name string, fn uintptr, args ...uintptr) error {
	if r := uint32(ffi.Call(fn, args...)); r != 0 {
		return &Error{Function: name, Status: r}
	}
	return nil
}

// lastError calls a function that reports failure by returning 0.
func lastError(name string, fn uintptr, args ...uintptr) (uintptr, error) {
	r, _, errno := syscall.SyscallN(fn, args...)
	if r == 0 {
		return 0, &Error{Function: name, Status: uint32(errno)}
	}
	return r, nil
}

// wide returns s as a NUL-terminated UTF-16 string in pinned memory.
func wide(pins *mem.Pins, s string) (uintptr, error) {
	u, err := syscall.UTF16FromString(s)
	if err != nil {
		return 0, errors.New("cng: a name holds a NUL")
	}
	b, at := pins.Alloc(2 * len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return at, nil
}

func input(pins *mem.Pins, data []byte) uintptr {
	b, at := pins.Alloc(len(data))
	copy(b, data)
	return at
}

// Key is an open key. The zero value holds nothing.
type Key struct {
	h uintptr
	// owned says that h is this Key's to free.
	owned bool
	// cert is the context the key came from, kept while the key is used.
	cert uintptr
	// silent says that the provider is to show no window.
	silent bool
}

// Close frees the key.
func (k *Key) Close() {
	if k.h != 0 && k.owned {
		ffi.Call(api.freeObject, k.h)
	}
	if k.cert != 0 {
		ffi.Call(api.freeCertificate, k.cert)
	}
	*k = Key{}
}

// ErrNoCertificate is returned by FindCertificateKey when the store does not
// hold the certificate with a key.
var ErrNoCertificate = errors.New("cng: no such certificate with a key")

// openStore opens a system store of the current user or the machine, read-only
// and only if it is there.
func openStore(pins *mem.Pins, store string, machine bool) (uintptr, error) {
	name, err := wide(pins, store)
	if err != nil {
		return 0, err
	}
	// CERT_STORE_PROV_SYSTEM_W; CERT_STORE_OPEN_EXISTING_FLAG |
	// CERT_STORE_READONLY_FLAG and the location.
	flags := uintptr(0x4000 | 0x8000 | 0x10000)
	if machine {
		flags = 0x4000 | 0x8000 | 0x20000
	}
	return lastError("CertOpenStore", api.openStore, 10, 0, 0, flags, name)
}

// ErrTooMany is returned by ListCertificates for a store that holds more than
// it was asked to read.
var ErrTooMany = errors.New("cng: the store holds too much")

// ListCertificates returns the certificates of a system store that the store
// records a private key for. No key is opened. It reads at most entries
// certificates and keeps at most octets of them.
func ListCertificates(store string, machine bool, entries, octets int) ([][]byte, error) {
	if err := load(); err != nil {
		return nil, err
	}
	var pins mem.Pins
	defer pins.Free()
	h, err := openStore(&pins, store, machine)
	if err != nil {
		return nil, err
	}
	defer ffi.Call(api.closeStore, h, 0)
	_, sizeAt := pins.Alloc(4)
	var out [][]byte
	var cert uintptr
	for seen, total := 0, 0; ; seen++ {
		// The previous context is freed by the call.
		next, _, errno := syscall.SyscallN(api.enumCertificates, h, cert)
		if next == 0 {
			// CRYPT_E_NOT_FOUND and ERROR_NO_MORE_FILES end the list.
			if s := uint32(errno); s != 0 && s != 0x80092004 && s != 18 {
				return nil, &Error{Function: "CertEnumCertificatesInStore", Status: s}
			}
			return out, nil
		}
		cert = next
		if seen >= entries {
			break
		}
		// CERT_KEY_PROV_INFO_PROP_ID, asked for its size only: it is there
		// for a certificate with a key.
		if uint32(ffi.Call(api.certificateProperty, cert, 2, 0, sizeAt)) == 0 {
			continue
		}
		der := encoded(cert)
		if total += len(der); total > octets {
			break
		}
		if len(der) != 0 {
			out = append(out, der)
		}
	}
	ffi.Call(api.freeCertificate, cert)
	return nil, ErrTooMany
}

// FindCertificateKey returns the CNG key of the certificate encoded as der in a
// system store of the current user or the machine. The store is opened
// read-only.
func FindCertificateKey(store string, machine bool, der []byte, silent bool) (*Key, error) {
	if err := load(); err != nil {
		return nil, err
	}
	var pins mem.Pins
	defer pins.Free()
	h, err := openStore(&pins, store, machine)
	if err != nil {
		return nil, err
	}
	defer ffi.Call(api.closeStore, h, 0)

	// CERT_FIND_HASH takes a CRYPT_HASH_BLOB with the SHA-1 thumbprint; the
	// encodings are compared below.
	thumbprint := sha1.Sum(der)
	blob, blobAt := pins.Alloc(16)
	binary.LittleEndian.PutUint32(blob, uint32(len(thumbprint)))
	binary.LittleEndian.PutUint64(blob[8:], uint64(input(&pins, thumbprint[:])))

	var cert uintptr
	for range 100 {
		// The previous context is freed by the call.
		cert = ffi.Call(api.findCertificate, h, 0x10001, 0, 0x10000, blobAt, cert)
		if cert == 0 {
			return nil, ErrNoCertificate
		}
		if !bytes.Equal(encoded(cert), der) {
			continue
		}
		key, err := acquire(&pins, cert, silent)
		if err == nil {
			return key, nil // keeps cert
		}
		var e *Error
		// CRYPT_E_NO_KEY_PROPERTY: a certificate without a key.
		if !errors.As(err, &e) || e.Status != 0x8009200b {
			ffi.Call(api.freeCertificate, cert)
			return nil, err
		}
	}
	ffi.Call(api.freeCertificate, cert)
	return nil, ErrNoCertificate
}

// encoded returns the certificate of a CERT_CONTEXT: pbCertEncoded at offset 8
// and cbCertEncoded at offset 16.
func encoded(cert uintptr) []byte {
	c := mem.Read(cert, 24)
	n := binary.LittleEndian.Uint32(c[16:])
	if n > 1<<24 {
		return nil
	}
	return mem.Read(uintptr(binary.LittleEndian.Uint64(c[8:])), int(n))
}

func acquire(pins *mem.Pins, cert uintptr, silent bool) (*Key, error) {
	// CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG, CRYPT_ACQUIRE_COMPARE_KEY_FLAG (the
	// key has to be the certificate's) and CRYPT_ACQUIRE_SILENT_FLAG.
	flags := uintptr(0x40000 | 0x4)
	if silent {
		flags |= 0x40
	}
	handle, handleAt := pins.Alloc(8)
	_, specAt := pins.Alloc(4)
	free, freeAt := pins.Alloc(4)
	if _, err := lastError("CryptAcquireCertificatePrivateKey", api.acquireKey,
		cert, flags, 0, handleAt, specAt, freeAt); err != nil {
		return nil, err
	}
	return &Key{h: uintptr(binary.LittleEndian.Uint64(handle)), owned: binary.LittleEndian.Uint32(free) != 0, cert: cert, silent: silent}, nil
}

// OpenKey opens a key by name.
func OpenKey(provider, name string, machine, silent bool) (*Key, error) {
	if err := load(); err != nil {
		return nil, err
	}
	var pins mem.Pins
	defer pins.Free()
	providerAt, err := wide(&pins, provider)
	if err != nil {
		return nil, err
	}
	nameAt, err := wide(&pins, name)
	if err != nil {
		return nil, err
	}
	out, outAt := pins.Alloc(8)
	if err := status("NCryptOpenStorageProvider", api.openProvider, outAt, providerAt, 0); err != nil {
		return nil, err
	}
	p := uintptr(binary.LittleEndian.Uint64(out))
	defer ffi.Call(api.freeObject, p)
	flags := uintptr(0)
	if machine {
		flags |= flagMachine
	}
	if silent {
		flags |= FlagSilent
	}
	key, keyAt := pins.Alloc(8)
	if err := status("NCryptOpenKey", api.openKey, p, keyAt, nameAt, 0, flags); err != nil {
		return nil, err
	}
	return &Key{h: uintptr(binary.LittleEndian.Uint64(key)), owned: true, silent: silent}, nil
}

// output runs a function that writes at most size octets and their number.
func output(name string, size int, call func(at, size, lengthAt uintptr) uint32) ([]byte, error) {
	var pins mem.Pins
	defer pins.Free()
	buf, at := pins.Alloc(size)
	length, lengthAt := pins.Alloc(4)
	if r := call(at, uintptr(size), lengthAt); r != 0 {
		return nil, &Error{Function: name, Status: r}
	}
	n := binary.LittleEndian.Uint32(length)
	if uint64(n) > uint64(size) {
		return nil, &Error{Function: name, Status: 0x80090028} // NTE_BUFFER_TOO_SMALL
	}
	return bytes.Clone(buf[:n]), nil
}

// quiet is the dwFlags of a call that reads something of the key.
func (k *Key) quiet() uintptr {
	if k.silent {
		return FlagSilent
	}
	return 0
}

func (k *Key) property(object uintptr, name string) ([]byte, error) {
	var pins mem.Pins
	defer pins.Free()
	at, err := wide(&pins, name)
	if err != nil {
		return nil, err
	}
	return output("NCryptGetProperty", 512, func(out, size, length uintptr) uint32 {
		return uint32(ffi.Call(api.getProperty, object, at, out, size, length, k.quiet()))
	})
}

// AlgorithmGroup returns "RSA", "ECDSA", "ECDH" or another group, or "".
func (k *Key) AlgorithmGroup() string {
	b, err := k.property(k.h, "Algorithm Group")
	if err != nil {
		return ""
	}
	var u []uint16
	for i := 0; i+1 < len(b); i += 2 {
		c := binary.LittleEndian.Uint16(b[i:])
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u))
}

// PublicBlob exports the public key as a BCRYPT_RSAPUBLIC_BLOB or
// BCRYPT_ECCPUBLIC_BLOB ("RSAPUBLICBLOB", "ECCPUBLICBLOB").
func (k *Key) PublicBlob(kind string) ([]byte, error) {
	var pins mem.Pins
	defer pins.Free()
	at, err := wide(&pins, kind)
	if err != nil {
		return nil, err
	}
	return output("NCryptExportKey", maxOutput, func(out, size, length uintptr) uint32 {
		return uint32(ffi.Call(api.exportKey, k.h, 0, at, 0, out, size, length, k.quiet()))
	})
}

// padding builds the BCRYPT_PKCS1_PADDING_INFO, BCRYPT_PSS_PADDING_INFO or
// BCRYPT_OAEP_PADDING_INFO of flags. hash is a CNG algorithm name, "" for none.
func padding(pins *mem.Pins, flags uint32, hash string, salt int) (uintptr, error) {
	if hash == "" {
		return 0, nil
	}
	name, err := wide(pins, hash)
	if err != nil {
		return 0, err
	}
	// The largest of the three: a name, a pointer and a length.
	info, at := pins.Alloc(24)
	binary.LittleEndian.PutUint64(info, uint64(name))
	if flags&FlagPSS != 0 {
		binary.LittleEndian.PutUint32(info[8:], uint32(salt))
	}
	return at, nil
}

// Sign signs a digest. flags and hash select the RSA padding and are zero for
// ECDSA, whose result is r and s of one length each.
func (k *Key) Sign(digest []byte, flags uint32, hash string, salt int) ([]byte, error) {
	var pins mem.Pins
	defer pins.Free()
	info, err := padding(&pins, flags, hash, salt)
	if err != nil {
		return nil, err
	}
	in := input(&pins, digest)
	return output("NCryptSignHash", maxOutput, func(out, size, length uintptr) uint32 {
		return uint32(ffi.Call(api.signHash, k.h, info, in, uintptr(len(digest)), out, size, length, uintptr(flags)))
	})
}

// Decrypt decrypts with the padding flags name; hash is that of OAEP. size is
// the length of the modulus.
func (k *Key) Decrypt(ciphertext []byte, flags uint32, hash string, size int) ([]byte, error) {
	var pins mem.Pins
	defer pins.Free()
	info, err := padding(&pins, flags, hash, 0)
	if err != nil {
		return nil, err
	}
	in := input(&pins, ciphertext)
	return output("NCryptDecrypt", size, func(out, n, length uintptr) uint32 {
		return uint32(ffi.Call(api.decrypt, k.h, in, uintptr(len(ciphertext)), info, out, n, length, uintptr(flags)))
	})
}

// Agree returns the raw ECDH secret with the peer's BCRYPT_ECCPUBLIC_BLOB,
// little-endian as CNG gives it.
func (k *Key) Agree(peer []byte, silent bool) ([]byte, error) {
	var pins mem.Pins
	defer pins.Free()
	kind, err := wide(&pins, "ECCPUBLICBLOB")
	if err != nil {
		return nil, err
	}
	// BCRYPT_KDF_RAW_SECRET.
	kdf, err := wide(&pins, "TRUNCATE")
	if err != nil {
		return nil, err
	}
	flags := uintptr(0)
	if silent {
		flags = FlagSilent
	}
	// The peer's key has to be in the provider of the private key.
	b, err := k.property(k.h, "Provider Handle")
	if err != nil {
		return nil, err
	}
	if len(b) != 8 {
		return nil, &Error{Function: "NCryptGetProperty", Status: 0x80090029} // NTE_NOT_SUPPORTED
	}
	provider := uintptr(binary.LittleEndian.Uint64(b))
	defer ffi.Call(api.freeObject, provider)
	public, publicAt := pins.Alloc(8)
	if err := status("NCryptImportKey", api.importKey,
		provider, 0, kind, 0, publicAt, input(&pins, peer), uintptr(len(peer)), flags); err != nil {
		return nil, err
	}
	defer ffi.Call(api.freeObject, uintptr(binary.LittleEndian.Uint64(public)))
	secret, secretAt := pins.Alloc(8)
	if err := status("NCryptSecretAgreement", api.secretAgreement,
		k.h, uintptr(binary.LittleEndian.Uint64(public)), secretAt, flags); err != nil {
		return nil, err
	}
	agreed := uintptr(binary.LittleEndian.Uint64(secret))
	defer ffi.Call(api.freeObject, agreed)
	return output("NCryptDeriveKey", 256, func(out, size, length uintptr) uint32 {
		return uint32(ffi.Call(api.deriveKey, agreed, kdf, 0, out, size, length, 0))
	})
}
