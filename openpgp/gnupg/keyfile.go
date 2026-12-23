package gnupg

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha1"
	"crypto/subtle"
	"slices"
	"strconv"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/ocb"
	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/packet"
)

// Protection says how a private key file keeps its secret.
type Protection uint8

// The protections.
const (
	// ProtectionNone keeps the secret in the clear.
	ProtectionNone Protection = iota
	// ProtectionOCB is openpgp-s2k3-ocb-aes, which current GnuPG writes.
	ProtectionOCB
	// ProtectionCBC is openpgp-s2k3-sha1-aes-cbc, the older form.
	ProtectionCBC
	// ProtectionShadowed marks a key held on a card or token: the file has no
	// secret.
	ProtectionShadowed
	// ProtectionOther is a form this package does not read.
	ProtectionOther
)

// String returns "none", "ocb-aes", "sha1-aes-cbc", "shadowed" or "other".
func (p Protection) String() string {
	switch p {
	case ProtectionNone:
		return "none"
	case ProtectionOCB:
		return "ocb-aes"
	case ProtectionCBC:
		return "sha1-aes-cbc"
	case ProtectionShadowed:
		return "shadowed"
	}
	return "other"
}

var errPassphrase = errs.New(errs.ErrPassphrase, "gnupg: wrong passphrase or altered key file")

// KeyFile is one private key file of private-keys-v1.d.
type KeyFile struct {
	Protection Protection

	key  *sexp // the algorithm list: (rsa (n ..) ...)
	lim  Limits
	data []byte
}

// ParseKeyFile reads a private key file, in the extended format or as a bare
// S-expression. A file without protection holds the secret in the clear, and so
// does the value returned.
func ParseKeyFile(data []byte, l Limits) (*KeyFile, error) {
	l = l.withDefaults()
	if len(data) > l.MaxKeyFileSize {
		return nil, limited("key file size")
	}
	text := data
	if len(data) == 0 || data[0] != '(' {
		var err error
		if text, err = keyValue(data); err != nil {
			return nil, err
		}
	}
	top, rest, err := parseSexp(text, l.MaxDepth)
	if err != nil {
		return nil, err
	}
	bad := malformed("key file")
	if len(bytes.TrimSpace(rest)) != 0 || len(top.list) < 2 || top.list[0].atom == nil {
		return nil, bad
	}
	f := &KeyFile{key: top.list[1], lim: l, data: data}
	if f.key.atom != nil || len(f.key.list) == 0 || f.key.list[0].atom == nil {
		return nil, bad
	}
	switch string(top.list[0].atom) {
	case "private-key":
		f.Protection = ProtectionNone
	case "shadowed-private-key":
		f.Protection = ProtectionShadowed
	case "protected-private-key":
		p := f.key.find("protected")
		if p == nil || len(p.list) < 2 {
			return nil, bad
		}
		switch string(p.list[1].atom) {
		case "openpgp-s2k3-ocb-aes":
			f.Protection = ProtectionOCB
		case "openpgp-s2k3-sha1-aes-cbc":
			f.Protection = ProtectionCBC
		default:
			f.Protection = ProtectionOther
		}
	default:
		return nil, bad
	}
	return f, nil
}

// keyValue returns the value of the Key field of the extended format: lines of
// "Name: value", continued on lines that start with a space.
func keyValue(data []byte) ([]byte, error) {
	var out []byte
	in, seen := false, false
	for len(data) > 0 {
		line := data
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			line, data = data[:i], data[i+1:]
		} else {
			data = nil
		}
		line = bytes.TrimSuffix(line, []byte("\r"))
		trimmed := bytes.TrimLeft(line, " \t")
		switch {
		case len(trimmed) == 0 || trimmed[0] == '#' && len(trimmed) != len(line) && !in:
		case len(trimmed) != len(line):
			if in {
				out = append(out, line[1:]...)
			}
		case line[0] == '#':
		default:
			name, value, ok := bytes.Cut(line, []byte(":"))
			if !ok {
				return nil, malformed("key file line")
			}
			if in = bytes.EqualFold(name, []byte("Key")); in {
				if seen {
					return nil, malformed("key file: two keys")
				}
				seen = true
				out = append(out, bytes.TrimLeft(value, " \t")...)
			}
		}
	}
	if !seen {
		return nil, malformed("key file: no key")
	}
	return out, nil
}

// SecretKey is an unlocked private key file.
type SecretKey struct {
	algorithm string
	curve     string
	params    map[string][]byte
}

// String does not show the secret.
func (SecretKey) String() string { return "gnupg.SecretKey(secret)" }

// GoString does not show the secret.
func (k SecretKey) GoString() string { return k.String() }

// public returns the public values the file names.
func (f *KeyFile) public() (algorithm string, n, q []byte) {
	// In an RSA key file without protection, q is a secret prime.
	switch algorithm = string(f.key.list[0].atom); algorithm {
	case "rsa":
		n = f.key.value("n")
	case "ecc":
		q = f.key.value("q")
	}
	return algorithm, n, q
}

// Unlock returns the private key. The passphrase is ignored for a file without
// protection. A wrong passphrase and an altered file give one error, which
// matches onecrypto.ErrPassphrase.
func (f *KeyFile) Unlock(passphrase []byte) (*SecretKey, error) {
	var secret []*sexp
	switch f.Protection {
	case ProtectionNone:
		secret = f.key.list[1:]
	case ProtectionOCB, ProtectionCBC:
		var err error
		if secret, err = f.decrypt(passphrase); err != nil {
			return nil, err
		}
	case ProtectionShadowed:
		return nil, unsupported("a key held on a token")
	default:
		return nil, unsupported("this key protection")
	}
	k := &SecretKey{algorithm: string(f.key.list[0].atom), curve: string(f.key.value("curve")), params: map[string][]byte{}}
	for _, e := range secret {
		if e.atom == nil && len(e.list) == 2 && e.list[0].atom != nil && e.list[1].atom != nil {
			switch name := string(e.list[0].atom); name {
			case "d", "p", "q", "u", "x":
				// In an elliptic curve key q is the public point.
				if name != "q" || k.algorithm != "ecc" {
					k.params[name] = e.list[1].atom
				}
			}
		}
	}
	return k, nil
}

func (f *KeyFile) decrypt(passphrase []byte) ([]*sexp, error) {
	bad := malformed("key file protection")
	// (protected MODE ((sha1 SALT "COUNT") IV) DATA)
	p := f.key.find("protected")
	if len(p.list) != 4 || p.list[2].atom != nil || len(p.list[2].list) != 2 || p.list[3].atom == nil {
		return nil, bad
	}
	s2k, iv := p.list[2].list[0], p.list[2].list[1].atom
	if s2k.atom != nil || len(s2k.list) != 3 || !s2k.is("sha1") || len(s2k.list[1].atom) != 8 {
		return nil, unsupported("this key derivation")
	}
	count, err := strconv.ParseInt(string(s2k.list[2].atom), 10, 64)
	if err != nil || count < 0 {
		return nil, bad
	}
	if count > f.lim.MaxS2KCount {
		return nil, limited("key derivation count")
	}
	key := iteratedSHA1(s2k.list[1].atom, passphrase, count)
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	data := p.list[3].atom
	var plain []byte
	if f.Protection == ProtectionOCB {
		aead, err := ocb.New(block)
		if err != nil {
			return nil, err
		}
		if len(iv) != aead.NonceSize() {
			return nil, bad
		}
		// The associated data is the public key list, without the protected
		// element.
		public := &sexp{list: slices.DeleteFunc(slices.Clone(f.key.list), func(e *sexp) bool { return e == p })}
		if plain, err = aead.Open(nil, iv, data, public.appendCanonical(nil)); err != nil {
			return nil, errPassphrase
		}
	} else {
		if len(iv) != aes.BlockSize || len(data) == 0 || len(data)%aes.BlockSize != 0 {
			return nil, bad
		}
		plain = make([]byte, len(data))
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, data)
	}
	top, _, err := parseSexp(plain, f.lim.MaxDepth)
	if err != nil || len(top.list) == 0 || top.list[0].atom != nil {
		return nil, errPassphrase
	}
	secret := top.list[0].list
	if f.Protection == ProtectionCBC {
		// SHA-1 over the whole key list, with the secret values where the
		// protected element stood.
		hash := top.find("hash")
		if hash == nil || len(hash.list) != 3 || string(hash.list[1].atom) != "sha1" {
			return nil, errPassphrase
		}
		full := &sexp{}
		for _, e := range f.key.list {
			if e == p {
				full.list = append(full.list, secret...)
			} else {
				full.list = append(full.list, e)
			}
		}
		sum := sha1.Sum(full.appendCanonical(nil))
		if subtle.ConstantTimeCompare(sum[:], hash.list[2].atom) != 1 {
			return nil, errPassphrase
		}
	}
	return secret, nil
}

// iteratedSHA1 is the iterated and salted S2K (RFC 9580 3.7.1.3) with SHA-1,
// for a 16-octet key.
func iteratedSHA1(salt, passphrase []byte, count int64) []byte {
	unit := append(slices.Clone(salt), passphrase...)
	// Whole units are hashed in blocks, which is much faster.
	block := bytes.Repeat(unit, max(1, 4096/len(unit)))
	defer clear(unit)
	defer clear(block)
	count = max(count, int64(len(unit)))
	h := sha1.New()
	for count > 0 {
		n := min(count, int64(len(block)))
		h.Write(block[:n])
		count -= n
	}
	return h.Sum(nil)[:16]
}

// samePoint compares public points, which may carry the prefix 0x40 that
// marks a native encoding in one place and not in the other.
func samePoint(a, b []byte) bool {
	strip := func(p []byte) []byte {
		if (len(p) == 33 || len(p) == 57 || len(p) == 58) && p[0] == 0x40 {
			return p[1:]
		}
		return p
	}
	return len(a) > 0 && bytes.Equal(strip(a), strip(b))
}

// matches reports whether the file is the private half of the public key,
// going by the public value.
func (f *KeyFile) matches(pub *packet.PublicKey) bool {
	algorithm, n, q := f.public()
	switch pub.Algorithm {
	case packet.RSA, packet.RSAEncryptOnly, packet.RSASignOnly:
		return algorithm == "rsa" && len(pub.MPIs) == 2 && bytes.Equal(bytes.TrimLeft(n, "\x00"), pub.MPIs[0].Bytes)
	case packet.ECDSA, packet.EdDSALegacy, packet.ECDH:
		return algorithm == "ecc" && len(pub.MPIs) == 1 && samePoint(bytes.TrimLeft(q, "\x00"), pub.MPIs[0].Bytes)
	case packet.Ed25519, packet.X25519, packet.Ed448, packet.X448:
		return algorithm == "ecc" && samePoint(q, pub.Raw)
	}
	return false
}

// secretFields returns the secret part of a secret key packet for pub.
func (k *SecretKey) secretFields(pub *packet.PublicKey) ([]byte, error) {
	var out []byte
	mpis := func(names ...string) error {
		for _, name := range names {
			v, ok := k.params[name]
			if !ok || len(v) > 8192 {
				return malformed("key file: secret values")
			}
			m := packet.NewMPI(v)
			out = append(append(out, byte(m.Bits>>8), byte(m.Bits)), m.Bytes...)
		}
		return nil
	}
	var err error
	switch pub.Algorithm {
	case packet.RSA, packet.RSAEncryptOnly, packet.RSASignOnly:
		err = mpis("d", "p", "q", "u")
	case packet.ECDSA, packet.EdDSALegacy, packet.ECDH:
		err = mpis("d")
	case packet.Ed25519, packet.X25519, packet.Ed448, packet.X448:
		d := k.params["d"]
		if len(d) == 0 || len(d) > len(pub.Raw) {
			return nil, malformed("key file: secret values")
		}
		out = append(make([]byte, len(pub.Raw)-len(d)), d...)
	default:
		return nil, unsupported("this algorithm")
	}
	return out, err
}

// Attach returns a copy of the certificate that holds, unprotected, the secret
// key of the file, for [openpgp.Sign] and [openpgp.Decrypt]. The file must hold
// the private half of one of the certificate's keys, going by the public value;
// that the two belong together is checked when the key is used.
func (f *KeyFile) Attach(c *openpgp.Certificate, secret *SecretKey) (*openpgp.Certificate, error) {
	var buf bytes.Buffer
	if _, err := c.WriteSecretTo(&buf); err != nil {
		return nil, err
	}
	packets, err := packet.Parse(buf.Bytes(), f.lim.OpenPGP)
	if err != nil {
		return nil, err
	}
	var out []byte
	found := false
	for _, p := range packets {
		pk, ok := p.Packet.(*packet.PublicKey)
		if sk, isSecret := p.Packet.(*packet.SecretKey); isSecret {
			pk, ok = &sk.PublicKey, true
		}
		var next packet.Packet = p.Packet
		if ok && f.matches(pk) {
			fields, err := secret.secretFields(pk)
			if err != nil {
				return nil, err
			}
			if pk.Version < 6 {
				var sum uint16
				for _, b := range fields {
					sum += uint16(b)
				}
				fields = append(fields, byte(sum>>8), byte(sum))
			}
			next, found = &packet.SecretKey{PublicKey: *pk, Data: fields}, true
			defer clear(fields)
		}
		if out, err = packet.AppendPacket(out, next); err != nil {
			return nil, err
		}
	}
	if !found {
		return nil, errs.New(errs.ErrWrongKey, "gnupg: the key file is not of this certificate")
	}
	ring, err := openpgp.ParseCertificates(out, f.lim.OpenPGP)
	if err != nil {
		return nil, err
	}
	return ring[0], nil
}
