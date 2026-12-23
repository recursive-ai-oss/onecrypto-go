package sshkey

import (
	"bytes"
	//lint:ignore SA1019 legacy DSA keys are read, never made
	"crypto/dsa"
	"math/big"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/pbe"
	"recursiveai.org/go/onecrypto/policy"
)

// KeyTypeDSA is the DSA key type. It is legacy: keys of it are read only by the
// functions named for DSA, and nothing here writes private keys or signatures
// of it. [ParsePublicKey], [ParsePrivateKey] and [ParseCertificate] refuse it.
const KeyTypeDSA = "ssh-dss"

// dsaPublic reads p, q, g and y (RFC 4253 6.6). Only the sizes SSH defines, a
// p of 1024 bits and a q of 160, are read.
func dsaPublic(r *Reader) (*dsa.PublicKey, error) {
	var v [4]*big.Int
	for i := range v {
		b, err := r.Mpint()
		if err != nil {
			return nil, err
		}
		if len(b) > 128 {
			return nil, unsupported("DSA key size")
		}
		v[i] = new(big.Int).SetBytes(b)
	}
	p, q, g, y := v[0], v[1], v[2], v[3]
	if p.BitLen() != 1024 || q.BitLen() != 160 {
		return nil, unsupported("DSA key size")
	}
	one := big.NewInt(1)
	if p.Bit(0) == 0 || q.Bit(0) == 0 || g.Cmp(one) <= 0 || g.Cmp(p) >= 0 || y.Cmp(one) <= 0 || y.Cmp(p) >= 0 {
		return nil, malformed("DSA public key")
	}
	return &dsa.PublicKey{Parameters: dsa.Parameters{P: p, Q: q, G: g}, Y: y}, nil
}

// ParseDSAPublicKey reads the wire encoding of an "ssh-dss" public key, for old
// equipment that has nothing else. It reads no other type.
func ParseDSAPublicKey(blob []byte) (*PublicKey, error) {
	if len(blob) > maxBlobSize {
		return nil, errs.New(errs.ErrLimit, "sshkey: public key too large")
	}
	if typ, err := NewReader(blob).text(); err != nil || typ != KeyTypeDSA {
		return nil, unsupported("key type: not ssh-dss")
	}
	return parseAnyPublicKey(blob)
}

// ParseDSAAuthorizedKey is [ParseAuthorizedKey] for an "ssh-dss" line.
func ParseDSAAuthorizedKey(line []byte) (*PublicKey, error) {
	options, _, blob, comment, err := splitLine(line)
	if err != nil {
		return nil, err
	}
	k, err := ParseDSAPublicKey(blob)
	if err != nil {
		return nil, err
	}
	k.Options, k.Comment = options, comment
	return k, nil
}

// parseAnyPublicKey is ParsePublicKey that reads ssh-dss too.
func parseAnyPublicKey(blob []byte) (*PublicKey, error) {
	if len(blob) > maxBlobSize {
		return nil, errs.New(errs.ErrLimit, "sshkey: public key too large")
	}
	r := NewReader(blob)
	typ, err := r.text()
	if err != nil {
		return nil, err
	}
	if typ != KeyTypeDSA {
		return ParsePublicKey(blob)
	}
	blob = bytes.Clone(blob)
	r = NewReader(blob)
	r.Bytes() // the type, read above
	key, err := dsaPublic(r)
	if err != nil {
		return nil, err
	}
	if r.Len() != 0 {
		return nil, malformed("public key: trailing data")
	}
	return &PublicKey{Type: typ, Blob: blob, key: key}, nil
}

// ParseDSAPrivateKey opens an openssh-key-v1 file that holds an "ssh-dss" key,
// with the passphrase rules and errors of [ParsePrivateKey]. The Key of the
// result is a *dsa.PrivateKey. It reads no other key type.
//
// That the private number belongs to the public key is not checked, as the
// arithmetic for it is not constant time.
func ParseDSAPrivateKey(data, passphrase []byte, limits policy.Limits) (*PrivateKey, error) {
	v, err := readEnvelope(data, ParseDSAPublicKey)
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
	clear(plain)
	if err != nil && encrypted {
		return nil, pbe.ErrDecrypt
	}
	if err == nil {
		var p *policy.Policy
		k.Warnings = append(k.Warnings, protectionWarnings(v.Cipher)...)
		k.Warnings = append(k.Warnings, p.Check(policy.DSA, policy.UseVerify, time.Now()))
	}
	return k, err
}
