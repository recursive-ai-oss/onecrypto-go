package inventory

import (
	"bytes"
	"compress/bzip2"
	"compress/flate"
	"compress/zlib"
	"encoding/asn1"
	"io"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

func (s *scanner) pgpArmor(it *Item, text []byte) {
	a, err := packet.DecodeArmor(text, nil)
	if err != nil {
		s.problem(it.Location, err)
		return
	}
	packets, err := packet.Parse(a.Data, s.o.Limits)
	if err != nil {
		s.problem(it.Location, err)
		return
	}
	s.pgp(it, packets)
}

// pgpBinary reads binary OpenPGP data, reporting whether it is that.
func (s *scanner) pgpBinary(it *Item) bool {
	if it.Data[0]&0x80 == 0 {
		return false
	}
	packets, err := packet.Parse(it.Data, s.o.Limits)
	if err != nil || len(packets) == 0 {
		return false
	}
	switch packets[0].Packet.(type) {
	case *packet.PublicKey, *packet.SecretKey, *packet.PublicKeySessionKey, *packet.SymmetricKeySessionKey,
		*packet.Signature, *packet.OnePassSignature, *packet.Compressed:
		s.pgp(it, packets)
		return true
	}
	return false
}

func pgpCipher(c packet.CipherAlgorithm) AlgorithmUse {
	names := map[packet.CipherAlgorithm]struct {
		name string
		bits int
	}{1: {"IDEA", 128}, 2: {"3DES", 168}, 3: {"CAST5", 128}, 4: {"Blowfish", 128}, 7: {"AES-128", 128},
		8: {"AES-192", 192}, 9: {"AES-256", 256}, 10: {"Twofish", 256}, 11: {"Camellia-128", 128},
		12: {"Camellia-192", 192}, 13: {"Camellia-256", 256}}
	n, ok := names[c]
	if !ok {
		n.name = "unknown cipher"
	}
	return use(n.name, cip, "", n.bits, "")
}

func pgpHash(h packet.HashAlgorithm) AlgorithmUse {
	name, ok := map[packet.HashAlgorithm]string{1: "MD5", 2: "SHA-1", 3: "RIPEMD-160", 8: "SHA-256", 9: "SHA-384",
		10: "SHA-512", 11: "SHA-224", 12: "SHA3-256", 14: "SHA3-512"}[h]
	if !ok {
		name = "unknown hash"
	}
	return use(name, hsh, "", 0, "")
}

func pgpAlgorithm(a packet.PublicKeyAlgorithm, role policy.Role) AlgorithmUse {
	names := map[packet.PublicKeyAlgorithm]string{
		packet.RSA: "RSA", packet.RSAEncryptOnly: "RSA", packet.RSASignOnly: "RSA", packet.Elgamal: "ElGamal",
		packet.DSA: "DSA", packet.ECDH: "ECDH", packet.ECDSA: "ECDSA", packet.EdDSALegacy: "EdDSA",
		packet.X25519: "X25519", packet.X448: "X448", packet.Ed25519: "Ed25519", packet.Ed448: "Ed448",
		30: "MLDSA65-Ed25519", 31: "MLDSA87-Ed448", 32: "SLH-DSA-SHAKE-128s", 33: "SLH-DSA-SHAKE-128f",
		34: "SLH-DSA-SHAKE-256s", 35: "ML-KEM-768+X25519", 36: "ML-KEM-1024+X448",
	}
	name, ok := names[a]
	if !ok {
		name = "unknown public-key algorithm"
	}
	u := use(name, role, "", 0, "")
	// RFC 9980: the composite algorithms of OpenPGP.
	switch a {
	case 30, 31, 35, 36:
		u.Class = policy.Hybrid
	}
	return u
}

// pgpKey describes a key packet (RFC 9580 5.5).
func pgpKey(k *packet.PublicKey) AlgorithmUse {
	role := sig
	switch k.Algorithm {
	case packet.ECDH, packet.X25519, packet.X448, packet.Elgamal, packet.RSAEncryptOnly, 35, 36:
		role = kex
	case packet.RSA:
		role = policy.RoleKey
	}
	u := pgpAlgorithm(k.Algorithm, role)
	switch k.Algorithm {
	case packet.RSA, packet.RSAEncryptOnly, packet.RSASignOnly, packet.DSA, packet.Elgamal:
		if len(k.MPIs) > 0 {
			u.Bits = int(k.MPIs[0].Bits)
		}
	case packet.ECDH, packet.ECDSA, packet.EdDSALegacy:
		// The packet holds the contents of the curve's identifier.
		var oid asn1.ObjectIdentifier
		if len(k.Curve) < 128 {
			raw := append(der.AppendHeader(nil, der.ClassUniversal, der.TagOID, false, len(k.Curve)), k.Curve...)
			if _, err := asn1.Unmarshal(raw, &oid); err == nil {
				if c, ok := curves[oid.String()]; ok {
					u.Curve, u.Bits = c.name, c.bits
				}
			}
		}
	case packet.Ed25519, packet.X25519:
		u.Bits = 255
	}
	return u
}

// pgp lists what a sequence of packets holds: each key, or the message or
// signature they make up.
func (s *scanner) pgp(it *Item, packets []*packet.Framed) {
	var keys []Asset
	message := Asset{Kind: EncryptedData, Usage: Encryption}
	signature := Asset{Kind: Signature}
	signed := map[string]bool{}
	addKey := func(kind Kind, k *packet.PublicKey) {
		if !s.count(it.Location) {
			return
		}
		keys = append(keys, Asset{Kind: kind, Usage: OpenPGP, Algorithms: []AlgorithmUse{pgpKey(k)}})
	}
	name := ""
	for _, f := range packets {
		switch p := f.Packet.(type) {
		case *packet.PublicKey:
			addKey(PublicKey, p)
		case *packet.SecretKey:
			addKey(PrivateKey, &p.PublicKey)
		case *packet.UserID:
			if name == "" {
				name = string(p.ID)
			}
		case *packet.PublicKeySessionKey:
			if len(message.Algorithms) < 64 {
				message.Algorithms = append(message.Algorithms, pgpAlgorithm(p.Algorithm, kex))
			}
		case *packet.SymmetricKeySessionKey:
			if len(message.Algorithms) < 64 {
				message.Algorithms = append(message.Algorithms, pgpCipher(p.Cipher))
			}
		case *packet.Encrypted:
			if p.Cipher != 0 {
				message.Algorithms = append(message.Algorithms, pgpCipher(p.Cipher))
			}
		case *packet.Signature:
			// The signatures inside a key block certify the keys.
			id := string([]byte{byte(p.Algorithm), byte(p.Hash)})
			if len(keys) == 0 && !signed[id] && len(signature.Algorithms) < 64 {
				signed[id] = true
				signature.Algorithms = append(signature.Algorithms, pgpAlgorithm(p.Algorithm, sig), pgpHash(p.Hash))
			}
		case *packet.Compressed:
			s.compressed(it, p)
		}
	}
	for _, k := range keys {
		k.Name = name
		it.Add(k)
	}
	if len(message.Algorithms) > 0 {
		it.Add(message)
	}
	if len(signature.Algorithms) > 0 {
		it.Add(signature)
	}
}

// compressed opens a compressed packet as a container, within the limits.
func (s *scanner) compressed(it *Item, p *packet.Compressed) {
	var r io.Reader
	switch p.Algorithm {
	case 0:
		r = bytes.NewReader(p.Data)
	case 1:
		r = flate.NewReader(bytes.NewReader(p.Data))
	case 2:
		z, err := zlib.NewReader(bytes.NewReader(p.Data))
		if err != nil {
			s.problem(it.Location, err)
			return
		}
		r = z
	case 3:
		r = bzip2.NewReader(bytes.NewReader(p.Data))
	default:
		return
	}
	s.member(it, "compressed", r)
}
