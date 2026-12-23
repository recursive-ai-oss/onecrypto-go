//go:build darwin && arm64 && !ios

// Package seckey calls the parts of Security.framework that find a
// certificate's key and use it. Errors are *Error; a returned Ref is the
// caller's to release.
package seckey

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"recursiveai.org/go/onecrypto/hwkeys/internal/ffi"
	"recursiveai.org/go/onecrypto/hwkeys/internal/mem"
)

// Ref is a CoreFoundation object, or 0.
type Ref uintptr

// Error is a failed call. Status is its OSStatus or CFError code.
type Error struct {
	Function string
	Status   int32
}

func (e *Error) Error() string { return fmt.Sprintf("%s: status %d", e.Function, e.Status) }

// Operations of SecKeyIsAlgorithmSupported (SecKeyOperationType).
const (
	Sign     = 0
	Decrypt  = 3
	Exchange = 4
)

// maxData bounds what is read out of a CFData.
const maxData = 1 << 16

var api struct {
	once sync.Once
	err  error

	release, dataCreate, dataLength, dataBytes, dictionaryCreate, errorCode             uintptr
	certificate, identity, identityKey, keyCreate, sign, decrypt, exchange, isSupported uintptr
	keychainOpen, keychainStatus, getInteraction, setInteraction                        uintptr
	keyCallBacks, valueCallBacks                                                        uintptr
	arrayCreate, arrayCount, arrayValue, arrayCallBacks, booleanTrue                    uintptr
	copyMatching, identityCertificate, certificateData                                  uintptr
	security                                                                            uintptr
}

func load() error {
	api.once.Do(func() {
		bind := func(path string, names map[string]*uintptr) uintptr {
			if api.err != nil {
				return 0
			}
			h, err := ffi.Open(path)
			if err != nil {
				api.err = err
				return 0
			}
			for name, fn := range names {
				if *fn, err = ffi.Sym(h, name); err != nil {
					api.err = err
					return 0
				}
			}
			return h
		}
		bind("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", map[string]*uintptr{
			"CFRelease": &api.release, "CFDataCreate": &api.dataCreate, "CFDataGetLength": &api.dataLength,
			"CFDataGetBytePtr": &api.dataBytes, "CFDictionaryCreate": &api.dictionaryCreate,
			"CFErrorGetCode": &api.errorCode,
			"CFArrayCreate":  &api.arrayCreate, "CFArrayGetCount": &api.arrayCount,
			"CFArrayGetValueAtIndex": &api.arrayValue,
			// A structure and a variable: their addresses are bound.
			"kCFTypeArrayCallBacks": &api.arrayCallBacks, "kCFBooleanTrue": &api.booleanTrue,
			// Structures: their addresses are what is passed.
			"kCFTypeDictionaryKeyCallBacks": &api.keyCallBacks, "kCFTypeDictionaryValueCallBacks": &api.valueCallBacks,
		})
		api.security = bind("/System/Library/Frameworks/Security.framework/Security", map[string]*uintptr{
			"SecCertificateCreateWithData": &api.certificate, "SecIdentityCreateWithCertificate": &api.identity,
			"SecIdentityCopyPrivateKey": &api.identityKey,
			"SecItemCopyMatching":       &api.copyMatching, "SecIdentityCopyCertificate": &api.identityCertificate,
			"SecCertificateCopyData": &api.certificateData, "SecKeyCreateWithData": &api.keyCreate,
			"SecKeyCreateSignature": &api.sign, "SecKeyCreateDecryptedData": &api.decrypt,
			"SecKeyCopyKeyExchangeResult": &api.exchange, "SecKeyIsAlgorithmSupported": &api.isSupported,
			"SecKeychainOpen": &api.keychainOpen, "SecKeychainGetStatus": &api.keychainStatus,
			"SecKeychainGetUserInteractionAllowed": &api.getInteraction,
			"SecKeychainSetUserInteractionAllowed": &api.setInteraction,
		})
	})
	return api.err
}

// constant returns the value of an exported CFStringRef variable of Security.
func constant(name string) (Ref, error) {
	at, err := ffi.Sym(api.security, name)
	if err != nil {
		return 0, err
	}
	return Ref(binary.LittleEndian.Uint64(mem.Read(at, 8))), nil
}

// Release releases r, unless it is 0.
func Release(r Ref) {
	if r != 0 {
		ffi.Call(api.release, uintptr(r))
	}
}

var interaction sync.Mutex

// Run calls f with the windows of the keychain allowed or suppressed. The
// setting belongs to the process, so calls take turns and the previous value is
// put back.
func Run(allow bool, f func() error) error {
	if err := load(); err != nil {
		return err
	}
	interaction.Lock()
	defer interaction.Unlock()
	if allow {
		return f()
	}
	var pins mem.Pins
	defer pins.Free()
	before, at := pins.Alloc(1)
	if s := int32(ffi.Call(api.getInteraction, at)); s != 0 {
		return &Error{Function: "SecKeychainGetUserInteractionAllowed", Status: s}
	}
	if s := int32(ffi.Call(api.setInteraction, 0)); s != 0 {
		return &Error{Function: "SecKeychainSetUserInteractionAllowed", Status: s}
	}
	defer ffi.Call(api.setInteraction, uintptr(before[0]))
	return f()
}

func data(b []byte) (Ref, error) {
	var pins mem.Pins
	defer pins.Free()
	in, at := pins.Alloc(len(b))
	copy(in, b)
	r := Ref(ffi.Call(api.dataCreate, 0, at, uintptr(len(b))))
	if r == 0 {
		return 0, &Error{Function: "CFDataCreate"}
	}
	return r, nil
}

// bytesOf copies the contents of a CFData and releases it.
func bytesOf(r Ref) ([]byte, error) {
	defer Release(r)
	n := int(ffi.Call(api.dataLength, uintptr(r)))
	if n < 0 || n > maxData {
		return nil, &Error{Function: "CFDataGetLength"}
	}
	if n == 0 {
		return []byte{}, nil
	}
	return mem.Read(ffi.Call(api.dataBytes, uintptr(r)), n), nil
}

// dictionary builds a CFDictionary of pairs of constants or objects.
func dictionary(pairs ...Ref) (Ref, error) {
	var pins mem.Pins
	defer pins.Free()
	n := len(pairs) / 2
	keys, keysAt := pins.Alloc(8 * n)
	values, valuesAt := pins.Alloc(8 * n)
	for i := range n {
		binary.LittleEndian.PutUint64(keys[8*i:], uint64(pairs[2*i]))
		binary.LittleEndian.PutUint64(values[8*i:], uint64(pairs[2*i+1]))
	}
	d := Ref(ffi.Call(api.dictionaryCreate, 0, keysAt, valuesAt, uintptr(n), api.keyCallBacks, api.valueCallBacks))
	if d == 0 {
		return 0, &Error{Function: "CFDictionaryCreate"}
	}
	return d, nil
}

// failed makes an *Error of a CFErrorRef written at out, and releases it.
func failed(function string, out []byte) error {
	e := &Error{Function: function}
	if r := Ref(binary.LittleEndian.Uint64(out)); r != 0 {
		e.Status = int32(ffi.Call(api.errorCode, uintptr(r)))
		Release(r)
	}
	return e
}

// NewKey makes a key in memory, in no keychain, from its external
// representation: PKCS #1 for RSA; 04 || X || Y, followed by K for a private
// key, for EC.
func NewKey(external []byte, rsa, private bool) (Ref, error) {
	if err := load(); err != nil {
		return 0, err
	}
	names := []string{"kSecAttrKeyType", "kSecAttrKeyTypeECSECPrimeRandom", "kSecAttrKeyClass", "kSecAttrKeyClassPublic"}
	if rsa {
		names[1] = "kSecAttrKeyTypeRSA"
	}
	if private {
		names[3] = "kSecAttrKeyClassPrivate"
	}
	pairs := make([]Ref, len(names))
	for i, name := range names {
		var err error
		if pairs[i], err = constant(name); err != nil {
			return 0, err
		}
	}
	attributes, err := dictionary(pairs...)
	if err != nil {
		return 0, err
	}
	defer Release(attributes)
	d, err := data(external)
	if err != nil {
		return 0, err
	}
	defer Release(d)
	var pins mem.Pins
	defer pins.Free()
	cfError, errorAt := pins.Alloc(8)
	key := Ref(ffi.Call(api.keyCreate, uintptr(d), uintptr(attributes), errorAt))
	if key == 0 {
		return 0, failed("SecKeyCreateWithData", cfError)
	}
	return key, nil
}

// openKeychain opens the keychain file at path. It never returns 0 without an
// error, so that nothing falls back to the user's own keychains.
func openKeychain(pins *mem.Pins, path string) (Ref, error) {
	name, nameAt := pins.Alloc(len(path) + 1)
	copy(name, path)
	out, outAt := pins.Alloc(8)
	if s := int32(ffi.Call(api.keychainOpen, nameAt, outAt)); s != 0 {
		return 0, &Error{Function: "SecKeychainOpen", Status: s}
	}
	keychain := Ref(binary.LittleEndian.Uint64(out))
	if keychain == 0 {
		return 0, &Error{Function: "SecKeychainOpen"}
	}
	// Opening a file that is not there succeeds; asking for its status does
	// not.
	_, statusAt := pins.Alloc(4)
	if s := int32(ffi.Call(api.keychainStatus, uintptr(keychain), statusAt)); s != 0 {
		Release(keychain)
		return 0, &Error{Function: "SecKeychainGetStatus", Status: s}
	}
	return keychain, nil
}

// ErrTooMany is returned by ListCertificates where there is more than it was
// asked to read.
var ErrTooMany = errors.New("seckey: too many identities")

// ListCertificates returns the certificates of the identities, which are the
// certificates with a private key, in the keychain file at path alone, or in the
// user's keychains when path is "". No key is used. It returns at most entries
// of them and at most octets together.
func ListCertificates(path string, entries, octets int) ([][]byte, error) {
	if err := load(); err != nil {
		return nil, err
	}
	var pins mem.Pins
	defer pins.Free()

	var pairs []Ref
	for _, name := range []string{"kSecClass", "kSecClassIdentity", "kSecMatchLimit", "kSecMatchLimitAll", "kSecReturnRef"} {
		c, err := constant(name)
		if err != nil {
			return nil, err
		}
		pairs = append(pairs, c)
	}
	pairs = append(pairs, Ref(binary.LittleEndian.Uint64(mem.Read(api.booleanTrue, 8))))
	if path != "" {
		keychain, err := openKeychain(&pins, path)
		if err != nil {
			return nil, err
		}
		defer Release(keychain)
		item, itemAt := pins.Alloc(8)
		binary.LittleEndian.PutUint64(item, uint64(keychain))
		list := Ref(ffi.Call(api.arrayCreate, 0, itemAt, 1, api.arrayCallBacks))
		if list == 0 {
			// Without the list the search would be of the user's keychains.
			return nil, &Error{Function: "CFArrayCreate"}
		}
		defer Release(list)
		key, err := constant("kSecMatchSearchList")
		if err != nil {
			return nil, err
		}
		pairs = append(pairs, key, list)
	}
	query, err := dictionary(pairs...)
	if err != nil {
		return nil, err
	}
	defer Release(query)

	found, foundAt := pins.Alloc(8)
	switch s := int32(ffi.Call(api.copyMatching, uintptr(query), foundAt)); s {
	case 0:
	case -25300: // errSecItemNotFound
		return nil, nil
	default:
		return nil, &Error{Function: "SecItemCopyMatching", Status: s}
	}
	identities := Ref(binary.LittleEndian.Uint64(found))
	defer Release(identities)
	n := int(ffi.Call(api.arrayCount, uintptr(identities)))
	if n < 0 || n > entries {
		return nil, ErrTooMany
	}
	var out [][]byte
	total := 0
	for i := range n {
		// The array keeps the identity.
		identity := ffi.Call(api.arrayValue, uintptr(identities), uintptr(i))
		der, err := certificateOf(identity, octets-total)
		if err != nil {
			return nil, err
		}
		total += len(der)
		out = append(out, der)
	}
	return out, nil
}

// certificateOf copies the certificate of an identity, of most octets at most.
func certificateOf(identity uintptr, most int) ([]byte, error) {
	var pins mem.Pins
	defer pins.Free()
	out, outAt := pins.Alloc(8)
	if s := int32(ffi.Call(api.identityCertificate, identity, outAt)); s != 0 {
		return nil, &Error{Function: "SecIdentityCopyCertificate", Status: s}
	}
	certificate := Ref(binary.LittleEndian.Uint64(out))
	defer Release(certificate)
	d := Ref(ffi.Call(api.certificateData, uintptr(certificate)))
	if d == 0 {
		return nil, &Error{Function: "SecCertificateCopyData"}
	}
	defer Release(d)
	n := int(ffi.Call(api.dataLength, uintptr(d)))
	if n < 0 || n > most {
		return nil, ErrTooMany
	}
	return mem.Read(ffi.Call(api.dataBytes, uintptr(d)), n), nil
}

// FindKey returns the private key of the certificate encoded as der, searching
// the keychain file at path alone, or the user's keychains when path is "".
func FindKey(der []byte, path string) (Ref, error) {
	if err := load(); err != nil {
		return 0, err
	}
	var pins mem.Pins
	defer pins.Free()

	var keychain Ref
	if path != "" {
		var err error
		if keychain, err = openKeychain(&pins, path); err != nil {
			return 0, err
		}
		defer Release(keychain)
	}

	d, err := data(der)
	if err != nil {
		return 0, err
	}
	defer Release(d)
	certificate := Ref(ffi.Call(api.certificate, 0, uintptr(d)))
	if certificate == 0 {
		return 0, &Error{Function: "SecCertificateCreateWithData"}
	}
	defer Release(certificate)

	identityOut, identityAt := pins.Alloc(8)
	if s := int32(ffi.Call(api.identity, uintptr(keychain), uintptr(certificate), identityAt)); s != 0 {
		return 0, &Error{Function: "SecIdentityCreateWithCertificate", Status: s}
	}
	identity := Ref(binary.LittleEndian.Uint64(identityOut))
	defer Release(identity)
	keyOut, keyAt := pins.Alloc(8)
	if s := int32(ffi.Call(api.identityKey, uintptr(identity), keyAt)); s != 0 {
		return 0, &Error{Function: "SecIdentityCopyPrivateKey", Status: s}
	}
	return Ref(binary.LittleEndian.Uint64(keyOut)), nil
}

// Supported reports whether key can do operation with the algorithm, named by
// its SecKeyAlgorithm constant.
func Supported(key Ref, operation int, algorithm string) bool {
	a, err := constant(algorithm)
	return err == nil && ffi.Call(api.isSupported, uintptr(key), uintptr(operation), uintptr(a))&0xff != 0
}

// operate calls SecKeyCreateSignature or SecKeyCreateDecryptedData.
func operate(function string, fn uintptr, key Ref, algorithm string, input []byte) ([]byte, error) {
	a, err := constant(algorithm)
	if err != nil {
		return nil, err
	}
	d, err := data(input)
	if err != nil {
		return nil, err
	}
	defer Release(d)
	var pins mem.Pins
	defer pins.Free()
	cfError, errorAt := pins.Alloc(8)
	out := Ref(ffi.Call(fn, uintptr(key), uintptr(a), uintptr(d), errorAt))
	if out == 0 {
		return nil, failed(function, cfError)
	}
	return bytesOf(out)
}

// SignDigest signs a digest.
func SignDigest(key Ref, algorithm string, digest []byte) ([]byte, error) {
	if err := load(); err != nil {
		return nil, err
	}
	return operate("SecKeyCreateSignature", api.sign, key, algorithm, digest)
}

// DecryptData decrypts.
func DecryptData(key Ref, algorithm string, ciphertext []byte) ([]byte, error) {
	if err := load(); err != nil {
		return nil, err
	}
	return operate("SecKeyCreateDecryptedData", api.decrypt, key, algorithm, ciphertext)
}

// Agree returns the ECDH secret of a private key and another party's point.
func Agree(key Ref, algorithm string, point []byte) ([]byte, error) {
	peer, err := NewKey(point, false, false)
	if err != nil {
		return nil, err
	}
	defer Release(peer)
	a, err := constant(algorithm)
	if err != nil {
		return nil, err
	}
	parameters, err := dictionary()
	if err != nil {
		return nil, err
	}
	defer Release(parameters)
	var pins mem.Pins
	defer pins.Free()
	cfError, errorAt := pins.Alloc(8)
	out := Ref(ffi.Call(api.exchange, uintptr(key), uintptr(a), uintptr(peer), uintptr(parameters), errorAt))
	if out == 0 {
		return nil, failed("SecKeyCopyKeyExchangeResult", cfError)
	}
	return bytesOf(out)
}
