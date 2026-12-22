package packet

import (
	"slices"

	"recursiveai.org/go/onecrypto/policy"
)

// SignatureType is the signature type octet (RFC 9580 5.2.1).
type SignatureType uint8

// The signature types.
const (
	SigBinary                  SignatureType = 0x00
	SigText                    SignatureType = 0x01
	SigStandalone              SignatureType = 0x02
	SigGenericCertification    SignatureType = 0x10
	SigPersonaCertification    SignatureType = 0x11
	SigCasualCertification     SignatureType = 0x12
	SigPositiveCertification   SignatureType = 0x13
	SigSubkeyBinding           SignatureType = 0x18
	SigPrimaryKeyBinding       SignatureType = 0x19
	SigDirectKey               SignatureType = 0x1f
	SigKeyRevocation           SignatureType = 0x20
	SigSubkeyRevocation        SignatureType = 0x28
	SigCertificationRevocation SignatureType = 0x30
	SigTimestamp               SignatureType = 0x40
	SigThirdPartyConfirmation  SignatureType = 0x50
)

// Signature is a signature packet (RFC 9580 5.2).
type Signature struct {
	// Version is 3, 4, 5 (LibrePGP) or 6.
	Version   uint8
	Type      SignatureType
	Algorithm PublicKeyAlgorithm
	Hash      HashAlgorithm

	// Created and IssuerKeyID are the fields of a version 3 signature; later
	// versions use subpackets.
	Created     uint32
	IssuerKeyID [8]byte

	Hashed, Unhashed []Subpacket

	// HashPrefix is the left 16 bits of the digest.
	HashPrefix [2]byte
	// Salt is the version 6 salt.
	Salt []byte
	// MPIs holds the signature value of RSA, DSA, ECDSA, EdDSALegacy and
	// Elgamal; Raw that of the other algorithms.
	MPIs []MPI
	Raw  []byte

	// hashed is the hashed portion exactly as read, from the version octet to
	// the end of the hashed subpackets.
	hashed []byte
}

// Tag returns the packet type.
func (s *Signature) Tag() Tag { return TagSignature }

// HashedPart returns the fields of the signature that are covered by the
// signature itself, exactly as they were read: for version 3 the type and time
// octets, for later versions everything from the version octet to the end of
// the hashed subpackets (RFC 9580 5.2.4).
func (s *Signature) HashedPart() ([]byte, error) {
	if s.hashed != nil {
		return s.hashed, nil
	}
	if s.Version == 3 {
		return be32([]byte{byte(s.Type)}, s.Created), nil
	}
	area, err := appendSubpackets(nil, s.Hashed)
	if err != nil {
		return nil, err
	}
	b := []byte{s.Version, byte(s.Type), byte(s.Algorithm), byte(s.Hash)}
	if s.Version == 6 {
		b = be32(b, uint32(len(area)))
	} else {
		if len(area) > 0xffff {
			return nil, malformed("signature: subpackets too long")
		}
		b = be16(b, uint16(len(area)))
	}
	return append(b, area...), nil
}

// AppendBody appends the packet body.
func (s *Signature) AppendBody(dst []byte) ([]byte, error) {
	h, err := s.HashedPart()
	if err != nil {
		return nil, err
	}
	if s.Version == 3 {
		dst = append(append(dst, 3, 5), h...)
		dst = append(dst, s.IssuerKeyID[:]...)
		dst = append(dst, byte(s.Algorithm), byte(s.Hash))
	} else {
		dst = append(dst, h...)
		area, err := appendSubpackets(nil, s.Unhashed)
		if err != nil {
			return nil, err
		}
		if s.Version == 6 {
			dst = be32(dst, uint32(len(area)))
		} else {
			if len(area) > 0xffff {
				return nil, malformed("signature: subpackets too long")
			}
			dst = be16(dst, uint16(len(area)))
		}
		dst = append(dst, area...)
	}
	dst = append(dst, s.HashPrefix[:]...)
	if s.Version == 6 {
		if len(s.Salt) > 255 {
			return nil, malformed("signature salt")
		}
		dst = append(append(dst, byte(len(s.Salt))), s.Salt...)
	}
	if s.Raw != nil {
		return append(dst, s.Raw...), nil
	}
	return appendMPIs(dst, s.MPIs)
}

// Known reports whether the signature value was decoded.
func (s *Signature) Known() bool {
	switch s.Algorithm {
	case RSA, RSAEncryptOnly, RSASignOnly, DSA, Elgamal, ECDSA, EdDSALegacy, Ed25519, Ed448,
		MLDSA65Ed25519, MLDSA87Ed448, SLHDSASHAKE128s, SLHDSASHAKE128f, SLHDSASHAKE256s:
		return true
	}
	return false
}

func readSignature(body []byte, l policy.Limits) (Packet, error) {
	bad := malformed("signature")
	c := &cursor{b: body}
	s := &Signature{Version: c.byte()}
	switch s.Version {
	case 3:
		if c.byte() != 5 {
			return nil, bad
		}
		s.hashed = c.take(5)
		if s.hashed != nil {
			h := &cursor{b: s.hashed}
			s.Type, s.Created = SignatureType(h.byte()), h.uint32()
		}
		copy(s.IssuerKeyID[:], c.take(8))
		s.Algorithm, s.Hash = PublicKeyAlgorithm(c.byte()), HashAlgorithm(c.byte())
	case 4, 5, 6:
		s.Type = SignatureType(c.byte())
		s.Algorithm, s.Hash = PublicKeyAlgorithm(c.byte()), HashAlgorithm(c.byte())
		count := func() (int, bool) {
			if s.Version == 6 {
				n := c.uint32()
				return int(n), int64(n) <= int64(len(c.b))
			}
			return int(c.uint16()), true
		}
		total := 0
		for _, out := range []*[]Subpacket{&s.Hashed, &s.Unhashed} {
			n, ok := count()
			if !ok {
				return nil, bad
			}
			area := c.take(n)
			if c.bad {
				return nil, bad
			}
			if total == 0 && s.hashed == nil {
				end := len(body) - len(c.b)
				s.hashed = body[:end:end]
			}
			sub, err := parseSubpackets(area, l.MaxSubpackets-total)
			if err != nil {
				return nil, err
			}
			total += len(sub)
			*out = sub
		}
	default:
		if c.bad {
			return nil, bad
		}
		return &Unknown{Type: TagSignature, Body: body}, nil
	}
	copy(s.HashPrefix[:], c.take(2))
	if s.Version == 6 {
		s.Salt = c.take(int(c.byte()))
	}
	if c.bad {
		return nil, bad
	}
	n := 0
	switch s.Algorithm {
	case RSA, RSAEncryptOnly, RSASignOnly:
		n = 1
	case DSA, ECDSA, EdDSALegacy, Elgamal:
		n = 2
	case Ed25519:
		s.Raw = c.take(64)
	case Ed448:
		s.Raw = c.take(114)
	default:
		s.Raw = c.rest()
	}
	if err := c.mpis(n, l, &s.MPIs); err != nil {
		return nil, err
	}
	if c.bad || len(c.b) != 0 {
		return nil, bad
	}
	return s, nil
}

// Subpacket is one signature subpacket (RFC 9580 5.2.3.7).
type Subpacket struct {
	Type     SubpacketType
	Critical bool
	// LengthOctets is the size of the length field as read: 1, 2 or 5. Zero
	// means the shortest.
	LengthOctets uint8
	Data         []byte
}

func appendSubpackets(dst []byte, subs []Subpacket) ([]byte, error) {
	for _, s := range subs {
		n := len(s.Data) + 1
		size := s.LengthOctets
		if size == 0 {
			size = 5
			if n < 192 {
				size = 1
			} else if n < 16320 {
				size = 2
			}
		}
		switch {
		case size == 1 && n < 192:
			dst = append(dst, byte(n))
		case size == 2 && n >= 192 && n < 16320:
			dst = append(dst, byte((n-192)>>8+192), byte(n-192))
		case size == 5:
			dst = be32(append(dst, 0xff), uint32(n))
		default:
			return nil, malformed("subpacket length")
		}
		t := byte(s.Type)
		if s.Critical {
			t |= 0x80
		}
		dst = append(append(dst, t), s.Data...)
	}
	return dst, nil
}

func parseSubpackets(area []byte, max int) ([]Subpacket, error) {
	var out []Subpacket
	c := &cursor{b: area}
	for len(c.b) > 0 {
		if len(out) >= max {
			return nil, limited("subpacket count")
		}
		var s Subpacket
		first := int(c.byte())
		n := first
		switch {
		case first < 192:
			s.LengthOctets = 1
		case first < 255:
			n, s.LengthOctets = (first-192)<<8+int(c.byte())+192, 2
		default:
			n, s.LengthOctets = int(int64(c.uint32())), 5
		}
		b := c.take(n)
		if c.bad || len(b) == 0 {
			return nil, malformed("subpacket")
		}
		s.Type, s.Critical, s.Data = SubpacketType(b[0]&0x7f), b[0]&0x80 != 0, slices.Clip(b[1:])
		out = append(out, s)
	}
	return out, nil
}

// SubpacketType is a signature subpacket type (RFC 9580 5.2.3.7).
type SubpacketType uint8

// The subpacket types.
const (
	SubCreationTime           SubpacketType = 2
	SubExpirationTime         SubpacketType = 3
	SubExportable             SubpacketType = 4
	SubTrust                  SubpacketType = 5
	SubRegularExpression      SubpacketType = 6
	SubRevocable              SubpacketType = 7
	SubKeyExpirationTime      SubpacketType = 9
	SubPreferredSymmetric     SubpacketType = 11
	SubRevocationKey          SubpacketType = 12
	SubIssuerKeyID            SubpacketType = 16
	SubNotation               SubpacketType = 20
	SubPreferredHash          SubpacketType = 21
	SubPreferredCompression   SubpacketType = 22
	SubKeyServerPreferences   SubpacketType = 23
	SubPreferredKeyServer     SubpacketType = 24
	SubPrimaryUserID          SubpacketType = 25
	SubPolicyURI              SubpacketType = 26
	SubKeyFlags               SubpacketType = 27
	SubSignerUserID           SubpacketType = 28
	SubReasonForRevocation    SubpacketType = 29
	SubFeatures               SubpacketType = 30
	SubSignatureTarget        SubpacketType = 31
	SubEmbeddedSignature      SubpacketType = 32
	SubIssuerFingerprint      SubpacketType = 33
	SubPreferredAEAD          SubpacketType = 34 // LibrePGP
	SubIntendedRecipient      SubpacketType = 35
	SubAttestedCertifications SubpacketType = 37
	SubPreferredAEADSuites    SubpacketType = 39
)

// HashedSubpacket returns the data of the first subpacket of the type in the
// hashed area, the only area the signature protects.
func (s *Signature) HashedSubpacket(t SubpacketType) ([]byte, bool) {
	for _, p := range s.Hashed {
		if p.Type == t {
			return p.Data, true
		}
	}
	return nil, false
}

func (s *Signature) hashedTime(t SubpacketType) (uint32, bool) {
	d, ok := s.HashedSubpacket(t)
	if !ok || len(d) != 4 {
		return 0, false
	}
	return (&cursor{b: d}).uint32(), true
}

// CreationTime returns when the signature says it was made, in seconds since
// 1970. ok is false when it has no hashed creation time.
func (s *Signature) CreationTime() (t uint32, ok bool) {
	if s.Version == 3 {
		return s.Created, true
	}
	return s.hashedTime(SubCreationTime)
}

// Lifetime returns the signature's validity in seconds after its creation, 0
// for no end.
func (s *Signature) Lifetime() uint32 {
	v, _ := s.hashedTime(SubExpirationTime)
	return v
}

// KeyLifetime returns the key's validity in seconds after the key's creation,
// 0 for no end.
func (s *Signature) KeyLifetime() uint32 {
	v, _ := s.hashedTime(SubKeyExpirationTime)
	return v
}

// Issuers returns every issuer the signature names, in either area, as
// fingerprints (20 or 32 octets) and key IDs (8 octets). They are hints for
// finding a key: only the signature itself proves who signed.
func (s *Signature) Issuers() (fingerprints, keyIDs [][]byte) {
	if s.Version == 3 {
		return nil, [][]byte{s.IssuerKeyID[:]}
	}
	for _, area := range [][]Subpacket{s.Hashed, s.Unhashed} {
		for _, p := range area {
			switch {
			case p.Type == SubIssuerFingerprint && len(p.Data) > 1:
				fingerprints = append(fingerprints, p.Data[1:])
			case p.Type == SubIssuerKeyID && len(p.Data) == 8:
				keyIDs = append(keyIDs, p.Data)
			}
		}
	}
	return fingerprints, keyIDs
}
