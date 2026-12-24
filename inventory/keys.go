package inventory

import (
	"crypto"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"strings"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/internal/pbe"
	"recursiveai.org/go/onecrypto/pkcs12"
	"recursiveai.org/go/onecrypto/pkcs8"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

// maxPrivateKey bounds the keys that are decoded: checking an enormous RSA
// key costs far more than its size suggests.
const maxPrivateKey = 16 << 10

// keyAsset describes a private key: only its algorithm and size leave here.
func keyAsset(info *pkcs8.PrivateKeyInfo) Asset {
	u := byOID(info.Algorithm.Algorithm, policy.RoleKey)[0]
	if len(info.PrivateKey) <= maxPrivateKey {
		if k, err := info.Key(); err == nil {
			if p, ok := k.(interface{ Public() crypto.PublicKey }); ok {
				if full, ok := publicUse(p.Public()); ok {
					u = full
				}
			}
		}
	}
	a := Asset{Kind: PrivateKey, Algorithms: []AlgorithmUse{u}}
	if u.Role == policy.RoleKeyEstablishment {
		a.Usage = Encryption
	}
	return a
}

func (s *scanner) privateKey(it *Item, data []byte) error {
	info, err := pkcs8.Parse(data, s.o.Limits)
	if err != nil {
		return err
	}
	it.Add(keyAsset(info))
	return nil
}

// otherPrivateKey reads the PKCS #1 and SEC 1 forms.
func (s *scanner) otherPrivateKey(it *Item, data []byte) error {
	if len(data) > maxPrivateKey {
		return errors.New("not a key")
	}
	info, err := pkcs8.FromPKCS1(data, policy.Limits{})
	if err != nil {
		if info, err = pkcs8.FromSEC1(data, policy.Limits{}); err != nil {
			return err
		}
	}
	it.Add(keyAsset(info))
	return nil
}

// unlock reports whether the password may be tried once more.
func (s *scanner) unlock(location string) bool {
	if len(s.o.Password) == 0 {
		return false
	}
	if s.unlocks >= s.o.MaxUnlocks {
		s.issue(location, LimitExceeded, "too many password-protected items")
		return false
	}
	s.unlocks++
	s.work.Refused = false
	return true
}

// overWork lists an item that was not opened because its key derivation did
// not fit in what the scan had left.
func (s *scanner) overWork(location string) bool {
	if !s.work.Refused {
		return false
	}
	s.issue(location, LimitExceeded, "not opened: the scan's limit on password work is reached")
	return true
}

// decryptKey is pkcs8.Decrypt under the scan's limit on password work.
func (s *scanner) decryptKey(data []byte) (*pkcs8.PrivateKeyInfo, error) {
	l := s.o.Limits.WithDefaults()
	alg, ciphertext, err := pbe.EncryptedKey(data, l)
	if err != nil {
		return nil, err
	}
	meter := pbe.NewMeter(l)
	meter.Total = &s.work
	var info *pkcs8.PrivateKeyInfo
	plain, err := pbe.Decrypt(meter, alg, ciphertext, pbe.Password{UTF8: s.o.Password}, func(p []byte) bool {
		info, err = pkcs8.Parse(p, l)
		return err == nil
	})
	clear(plain)
	if err != nil {
		return nil, err
	}
	return info, nil
}

var oidPBES2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}

// protection describes the password encryption of an AlgorithmIdentifier
// (RFC 8018 A.4).
func protection(alg pkix.AlgorithmIdentifier) []AlgorithmUse {
	if alg.Algorithm.Equal(oidPBES2) {
		if e, err := decodeDER(alg.Parameters); err == nil {
			if f, err := e.Children(); err == nil && len(f) == 2 {
				if enc, err := pkix.ParseAlgorithmIdentifier(f[1]); err == nil {
					return byOID(enc.Algorithm, cip)
				}
			}
		}
	}
	return byOID(alg.Algorithm, cip)
}

// encryptedKey reads an EncryptedPrivateKeyInfo (RFC 5958 3).
func (s *scanner) encryptedKey(it *Item, data []byte) error {
	bad := errors.New("not an encrypted key")
	e, err := decodeDER(data)
	if err != nil {
		return err
	}
	f, err := e.Children()
	if err != nil || len(f) != 2 || !f[1].IsUniversal(4) {
		return bad
	}
	alg, err := pkix.ParseAlgorithmIdentifier(f[0])
	if err != nil {
		return bad
	}
	a := Asset{Kind: PrivateKey}
	if s.unlock(it.Location) {
		if info, err := s.decryptKey(data); err == nil {
			a = keyAsset(info)
		} else if s.overWork(it.Location) {
		} else if errors.Is(err, onecrypto.ErrLimit) {
			s.problem(it.Location, err)
		} else {
			s.issue(it.Location, Encrypted, "the password does not open this key")
		}
	}
	a.Algorithms = append(a.Algorithms, protection(alg)...)
	it.Add(a)
	return nil
}

// legacyKey reads a PKCS #1, SEC 1 or DSA PEM block, encrypted with DEK-Info
// (RFC 1421) or not.
func (s *scanner) legacyKey(it *Item, b *pem.Block, text []byte) error {
	family, _, _ := strings.Cut(b.Type, " ")
	dek, encrypted := b.Headers["DEK-Info"]
	if !encrypted {
		if len(b.Bytes) > maxPrivateKey {
			return errors.New("key too large")
		}
		info, err := pkcs8.ParseBlock(b, nil, s.o.Limits)
		if err != nil {
			return err
		}
		it.Add(keyAsset(info))
		return nil
	}
	cipher, _, _ := strings.Cut(dek, ",")
	cipher = strings.ReplaceAll(cipher, "DES-EDE3", "3DES")
	if len(cipher) > 32 {
		cipher = "unknown"
	}
	a := Asset{Kind: PrivateKey, Algorithms: []AlgorithmUse{use(family, policy.RoleKey, "", 0, "")}}
	if s.unlock(it.Location) {
		if info, err := pkcs8.ParseBlock(b, s.o.Password, s.o.Limits); err == nil {
			a = keyAsset(info)
		} else if errors.Is(err, onecrypto.ErrPassphrase) {
			s.issue(it.Location, Encrypted, "the password does not open this key")
		}
	}
	a.Algorithms = append(a.Algorithms, use(cipher, cip, "", 0, ""))
	it.Add(a)
	return nil
}

// pkcs12 reads a key store (RFC 7292), reporting whether it is one.
func (s *scanner) pkcs12(it *Item, data []byte) bool {
	outline, err := pkcs12.Inspect(data, policy.Limits{})
	if err != nil {
		return false
	}
	store := Asset{Kind: KeyStore}
	for _, oid := range append(outline.SafeAlgorithms, outline.KeyAlgorithms...) {
		store.Algorithms = append(store.Algorithms, byOID(oid, cip)...)
	}
	if h := policy.HashAlgorithm(outline.MACHash); h != "" {
		store.Algorithms = append(store.Algorithms, use("HMAC-"+string(h), hsh, "", 0, ""))
	}
	id := it.Add(store)
	if !s.unlock(it.Location) {
		return true
	}
	parsed, err := pbe.PKCS12(data, s.o.Password, s.o.Limits, &s.work)
	// A store that was read only in part for want of work counts as not read.
	if s.overWork(it.Location) {
		return true
	}
	if err != nil {
		if errors.Is(err, onecrypto.ErrPassphrase) {
			s.issue(it.Location, Encrypted, "the password does not open this file")
		} else {
			s.problem(it.Location, err)
		}
		return true
	}
	file := parsed.(*pkcs12.File)
	for _, k := range file.Keys {
		if !s.count(it.Location) {
			return true
		}
		a := keyAsset(k.Info)
		a.DependsOn = []string{id}
		it.Add(a)
	}
	for _, c := range file.Certificates {
		if !s.count(it.Location) {
			return true
		}
		if err := s.certificate(it, c.Raw); err != nil {
			s.problem(it.Location, err)
		}
	}
	return true
}
