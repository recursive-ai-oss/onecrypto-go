package pkcs12

import (
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"unicode/utf16"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/pbe"
	"recursiveai.org/go/onecrypto/pkcs8"
)

// The defaults of new files.
const (
	// DefaultIterations is the iteration count of each derivation. It is the
	// most some widely used readers accept.
	DefaultIterations = 300_000
	// DefaultIterationBudget is the sum over a file that such readers accept,
	// with some room. When a file needs more derivations than fit at
	// DefaultIterations, each gets a smaller count.
	DefaultIterationBudget = 900_000

	minIterations = 1000
	saltLength    = 16
)

// MarshalOptions says how to write a file. A nil pointer, and each zero field,
// mean the default.
type MarshalOptions struct {
	// Cipher encrypts keys and certificates, AES-256-CBC by default.
	Cipher pkcs8.Cipher
	// Iterations is the count of each key derivation, at least 1000. The
	// default is [DefaultIterations] within [DefaultIterationBudget]. A higher
	// count makes guessing the password dearer and some readers refuse it.
	Iterations int
	// MACIterations overrides Iterations for the MAC.
	MACIterations int
	// IterationBudget, when positive, lowers the counts so that their sum over
	// the file stays within it, though not below 1000 each.
	IterationBudget int
	// MACHash is the hash of the MAC, SHA-256 by default.
	MACHash crypto.Hash
	// PBMAC1 protects integrity as in RFC 9579 instead of RFC 7292, which
	// fewer readers support.
	PBMAC1 bool
	// PlainCertificates leaves certificates, revocation lists and secrets
	// unencrypted.
	PlainCertificates bool
}

// Marshal writes a file holding a key, its certificate and the chain above it,
// with the default options. It is [New] followed by [File.Marshal].
func Marshal(key crypto.PrivateKey, cert *x509.Certificate, chain []*x509.Certificate, password []byte) ([]byte, error) {
	f, err := New(key, cert, chain)
	if err != nil {
		return nil, err
	}
	return f.Marshal(password, nil)
}

// Marshal writes the file in DER, protected by password, which is UTF-8. A nil
// password is refused; an empty one is allowed and protects nothing.
//
// Certificates, revocation lists and secrets go into one encrypted safe, and
// each key is encrypted by itself.
func (f *File) Marshal(password []byte, opts *MarshalOptions) ([]byte, error) {
	if password == nil {
		return nil, errs.New(errs.ErrPassphrase, "pkcs12: no passphrase was given")
	}
	var o MarshalOptions
	if opts != nil {
		o = *opts
	}
	bmp, err := pbe.BMPString(password)
	if err != nil {
		return nil, err
	}
	if o.MACHash == 0 {
		o.MACHash = crypto.SHA256
	}
	mac := -1
	for i, h := range macHashes {
		if h.hash == o.MACHash {
			mac = i
		}
	}
	if mac < 0 {
		return nil, errs.New(errs.ErrUnsupported, "pkcs12: unsupported MAC hash")
	}
	if o.Iterations == 0 {
		o.Iterations = DefaultIterations
		if o.IterationBudget == 0 {
			o.IterationBudget = DefaultIterationBudget
		}
	}
	if o.MACIterations == 0 {
		o.MACIterations = o.Iterations
	}
	if o.Iterations < minIterations || o.MACIterations < minIterations {
		return nil, errs.New(errs.ErrPolicy, "pkcs12: fewer than 1000 iterations")
	}
	clearSafe := len(f.Certificates)+len(f.CRLs)+len(f.Secrets) > 0
	if o.IterationBudget > 0 {
		n := 1 // the MAC
		if clearSafe && !o.PlainCertificates {
			n++
		}
		for _, k := range f.Keys {
			if !k.Unshrouded {
				n++
			}
		}
		share := max(o.IterationBudget/n, minIterations)
		o.Iterations = min(o.Iterations, share)
		o.MACIterations = min(o.MACIterations, share)
	}
	params := pbe.Params{Cipher: string(o.Cipher), Iterations: o.Iterations}

	var certBags, keyBags der.Builder
	for _, c := range f.Certificates {
		valueBag(&certBags, oidCertBag, oidX509Certificate, c.Raw, c.Attributes)
	}
	for _, c := range f.CRLs {
		valueBag(&certBags, oidCRLBag, oidX509CRL, c.Raw, c.Attributes)
	}
	for _, s := range f.Secrets {
		bag(&certBags, oidSecretBag, s.Attributes, func(b *der.Builder) {
			b.Sequence(func(b *der.Builder) {
				b.OID(s.Type)
				b.Explicit(0, func(b *der.Builder) { b.Raw(s.Value) })
			})
		})
	}
	for _, k := range f.Keys {
		if k.Info == nil {
			return nil, errs.New(errs.ErrFormat, "pkcs12: key without content")
		}
		if k.Unshrouded {
			bag(&keyBags, oidKeyBag, k.Attributes, func(b *der.Builder) { b.Raw(k.Info.Raw) })
			continue
		}
		alg, ct, err := pbe.Encrypt(params, password, k.Info.Raw)
		if err != nil {
			return nil, err
		}
		bag(&keyBags, oidShroudedKeyBag, k.Attributes, func(b *der.Builder) {
			b.Sequence(func(b *der.Builder) {
				b.Raw(alg)
				b.OctetString(ct)
			})
		})
	}

	var safes []func(*der.Builder)
	if clearSafe {
		contents, err := safeContents(&certBags)
		if err != nil {
			return nil, err
		}
		if o.PlainCertificates {
			safes = append(safes, dataContent(contents))
		} else {
			alg, ct, err := pbe.Encrypt(params, password, contents)
			if err != nil {
				return nil, err
			}
			safes = append(safes, func(b *der.Builder) {
				b.Sequence(func(b *der.Builder) {
					b.OID(oidEncryptedData)
					b.Explicit(0, func(b *der.Builder) {
						b.Sequence(func(b *der.Builder) {
							b.Int64(0)
							b.Sequence(func(b *der.Builder) {
								b.OID(oidData)
								b.Raw(alg)
								b.Primitive(der.ClassContext, 0, ct)
							})
						})
					})
				})
			})
		}
	}
	if len(f.Keys) > 0 {
		contents, err := safeContents(&keyBags)
		if err != nil {
			return nil, err
		}
		safes = append(safes, dataContent(contents))
	}
	var as der.Builder
	as.Sequence(func(b *der.Builder) {
		for _, s := range safes {
			s(b)
		}
	})
	authSafe, err := as.Bytes()
	if err != nil {
		return nil, errs.Wrap(errs.ErrFormat, "pkcs12: cannot encode the file", err)
	}

	macElement, err := macFor(o, mac, authSafe, password, bmp)
	if err != nil {
		return nil, err
	}
	var pfx der.Builder
	pfx.Sequence(func(b *der.Builder) {
		b.Int64(3)
		dataContent(authSafe)(b)
		b.Raw(macElement)
	})
	out, err := pfx.Bytes()
	if err != nil {
		return nil, errs.Wrap(errs.ErrFormat, "pkcs12: cannot encode the file", err)
	}
	return out, nil
}

// macFor returns the MacData element over authSafe.
func macFor(o MarshalOptions, mac int, authSafe, password, bmp []byte) ([]byte, error) {
	newHash := macHashes[mac].newHash
	size := newHash().Size()
	salt := make([]byte, saltLength)
	rand.Read(salt)
	iterations := o.MACIterations

	var alg der.Builder
	var key []byte
	if o.PBMAC1 {
		var prf asn1.ObjectIdentifier
		for _, h := range hmacOIDs {
			if h.hash == o.MACHash {
				prf = h.oid
			}
		}
		// RFC 9579 7: nothing with an output of 160 bits or less.
		if size <= 20 {
			return nil, errs.New(errs.ErrPolicy, "pkcs12: PBMAC1 is not written with SHA-1")
		}
		var err error
		key, err = pbe.PBKDF2{Salt: salt, Iterations: int64(iterations), Hash: newHash}.Key(password, size)
		if err != nil {
			return nil, err
		}
		hmacAlgorithm := func(b *der.Builder) {
			b.Sequence(func(b *der.Builder) { b.OID(prf); b.Null() })
		}
		alg.Sequence(func(b *der.Builder) {
			b.OID(pbe.OIDPBMAC1)
			b.Sequence(func(b *der.Builder) {
				b.Sequence(func(b *der.Builder) {
					b.OID(pbe.OIDPBKDF2)
					b.Sequence(func(b *der.Builder) {
						b.OctetString(salt)
						b.Int64(int64(iterations))
						b.Int64(int64(size))
						hmacAlgorithm(b)
					})
				})
				hmacAlgorithm(b)
			})
		})
		// RFC 9579 4: the salt and count of MacData are ignored and should
		// not be empty.
		salt, iterations = []byte("NOT USED"), 1
	} else {
		key = pbe.P12Derive(newHash, bmp, salt, pbe.P12MAC, int64(iterations), size)
		alg.Sequence(func(b *der.Builder) { b.OID(macHashes[mac].oid); b.Null() })
	}
	defer clear(key)
	algorithm, err := alg.Bytes()
	if err != nil {
		return nil, errs.Wrap(errs.ErrFormat, "pkcs12: cannot encode the MAC", err)
	}
	h := hmac.New(newHash, key)
	h.Write(authSafe)

	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.Sequence(func(b *der.Builder) {
			b.Raw(algorithm)
			b.OctetString(h.Sum(nil))
		})
		b.OctetString(salt)
		if iterations != 1 {
			b.Int64(int64(iterations))
		}
	})
	return b.Bytes()
}

// dataContent writes a ContentInfo of type data.
func dataContent(content []byte) func(*der.Builder) {
	return func(b *der.Builder) {
		b.Sequence(func(b *der.Builder) {
			b.OID(oidData)
			b.Explicit(0, func(b *der.Builder) { b.OctetString(content) })
		})
	}
}

func safeContents(bags *der.Builder) ([]byte, error) {
	list, err := bags.Bytes()
	if err != nil {
		return nil, errs.Wrap(errs.ErrFormat, "pkcs12: cannot encode a bag", err)
	}
	var b der.Builder
	b.Sequence(func(b *der.Builder) { b.Raw(list) })
	return b.Bytes()
}

func valueBag(b *der.Builder, id, kind asn1.ObjectIdentifier, raw []byte, a Attributes) {
	bag(b, id, a, func(b *der.Builder) {
		b.Sequence(func(b *der.Builder) {
			b.OID(kind)
			b.Explicit(0, func(b *der.Builder) { b.OctetString(raw) })
		})
	})
}

// bag writes a SafeBag.
func bag(b *der.Builder, id asn1.ObjectIdentifier, a Attributes, value func(*der.Builder)) {
	b.Sequence(func(b *der.Builder) {
		b.OID(id)
		b.Explicit(0, value)
		if a.FriendlyName == "" && a.LocalKeyID == nil {
			return
		}
		b.Set(func(b *der.Builder) {
			attribute := func(id asn1.ObjectIdentifier, value func(*der.Builder)) {
				b.Sequence(func(b *der.Builder) {
					b.OID(id)
					b.Set(value)
				})
			}
			if a.FriendlyName != "" {
				attribute(oidFriendlyName, func(b *der.Builder) {
					var name []byte
					for _, u := range utf16.Encode([]rune(a.FriendlyName)) {
						name = append(name, byte(u>>8), byte(u))
					}
					b.Primitive(der.ClassUniversal, der.TagBMPString, name)
				})
			}
			if a.LocalKeyID != nil {
				attribute(oidLocalKeyID, func(b *der.Builder) { b.OctetString(a.LocalKeyID) })
			}
		})
	})
}
