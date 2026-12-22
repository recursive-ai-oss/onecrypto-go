package packet

import (
	"io"

	"recursiveai.org/go/onecrypto/policy"
)

// OnePassSignature announces a signature that follows the signed data (RFC
// 9580 5.4).
type OnePassSignature struct {
	// Version is 3 or 6.
	Version   uint8
	Type      SignatureType
	Hash      HashAlgorithm
	Algorithm PublicKeyAlgorithm
	// KeyID is the version 3 signer.
	KeyID [8]byte
	// Salt and Fingerprint are the version 6 fields.
	Salt        []byte
	Fingerprint []byte
	// Nested is the last octet: zero when another one-pass signature of the
	// same data follows.
	Nested uint8
}

// Tag returns the packet type.
func (o *OnePassSignature) Tag() Tag { return TagOnePassSignature }

// AppendBody appends the packet body.
func (o *OnePassSignature) AppendBody(dst []byte) ([]byte, error) {
	dst = append(dst, o.Version, byte(o.Type), byte(o.Hash), byte(o.Algorithm))
	if o.Version == 6 {
		if len(o.Salt) > 255 || len(o.Fingerprint) != 32 {
			return nil, malformed("one-pass signature")
		}
		dst = append(append(dst, byte(len(o.Salt))), o.Salt...)
		dst = append(dst, o.Fingerprint...)
	} else {
		dst = append(dst, o.KeyID[:]...)
	}
	return append(dst, o.Nested), nil
}

func readOnePass(body []byte) (Packet, error) {
	c := &cursor{b: body}
	o := &OnePassSignature{Version: c.byte()}
	if o.Version != 3 && o.Version != 6 && !c.bad {
		return &Unknown{Type: TagOnePassSignature, Body: body}, nil
	}
	o.Type, o.Hash, o.Algorithm = SignatureType(c.byte()), HashAlgorithm(c.byte()), PublicKeyAlgorithm(c.byte())
	if o.Version == 6 {
		o.Salt = c.take(int(c.byte()))
		o.Fingerprint = c.take(32)
	} else {
		copy(o.KeyID[:], c.take(8))
	}
	o.Nested = c.byte()
	if c.bad || len(c.b) != 0 {
		return nil, malformed("one-pass signature")
	}
	return o, nil
}

// PublicKeySessionKey carries the session key encrypted to one recipient (RFC
// 9580 5.1).
type PublicKeySessionKey struct {
	// Version is 3 or 6.
	Version uint8
	// KeyID names the recipient in version 3; all zeros hides it.
	KeyID [8]byte
	// KeyVersion and Fingerprint name it in version 6; both empty hides it.
	KeyVersion  uint8
	Fingerprint []byte
	Algorithm   PublicKeyAlgorithm
	// Fields is the algorithm-specific part.
	Fields []byte
}

// Tag returns the packet type.
func (p *PublicKeySessionKey) Tag() Tag { return TagPublicKeySessionKey }

// AppendBody appends the packet body.
func (p *PublicKeySessionKey) AppendBody(dst []byte) ([]byte, error) {
	dst = append(dst, p.Version)
	if p.Version == 6 {
		if len(p.Fingerprint) == 0 {
			dst = append(dst, 0)
		} else {
			if len(p.Fingerprint) > 254 {
				return nil, malformed("session key packet")
			}
			dst = append(append(dst, byte(len(p.Fingerprint)+1), p.KeyVersion), p.Fingerprint...)
		}
	} else {
		dst = append(dst, p.KeyID[:]...)
	}
	return append(append(dst, byte(p.Algorithm)), p.Fields...), nil
}

func readPKESK(body []byte) (Packet, error) {
	c := &cursor{b: body}
	p := &PublicKeySessionKey{Version: c.byte()}
	switch {
	case p.Version == 3:
		copy(p.KeyID[:], c.take(8))
	case p.Version == 6:
		if n := int(c.byte()); n != 0 {
			p.KeyVersion = c.byte()
			p.Fingerprint = c.take(n - 1)
			if len(p.Fingerprint) == 0 {
				c.bad = true
			}
		}
	case !c.bad:
		return &Unknown{Type: TagPublicKeySessionKey, Body: body}, nil
	}
	p.Algorithm = PublicKeyAlgorithm(c.byte())
	p.Fields = c.rest()
	if c.bad {
		return nil, malformed("public-key session key")
	}
	return p, nil
}

// SymmetricKeySessionKey derives or carries a session key from a passphrase
// (RFC 9580 5.3).
type SymmetricKeySessionKey struct {
	// Version is 4, 5 (LibrePGP) or 6.
	Version uint8
	Cipher  CipherAlgorithm
	AEAD    AEADAlgorithm
	S2K     S2K
	IV      []byte
	// Data is the encrypted session key, with its tag in versions 5 and 6. It
	// is empty when a version 4 packet uses the derived key directly.
	Data []byte
	// Opaque holds what follows the version octet when the S2K or the mode is
	// unknown.
	Opaque []byte
}

// Tag returns the packet type.
func (s *SymmetricKeySessionKey) Tag() Tag { return TagSymmetricKeySessionKey }

// AppendBody appends the packet body.
func (s *SymmetricKeySessionKey) AppendBody(dst []byte) ([]byte, error) {
	dst = append(dst, s.Version)
	if s.Opaque != nil {
		return append(dst, s.Opaque...), nil
	}
	spec := s.S2K.append(nil)
	switch s.Version {
	case 6:
		params := append([]byte{byte(s.Cipher), byte(s.AEAD), byte(len(spec))}, spec...)
		params = append(params, s.IV...)
		if len(params) > 255 {
			return nil, malformed("session key packet")
		}
		dst = append(append(dst, byte(len(params))), params...)
	case 5:
		dst = append(append(append(dst, byte(s.Cipher), byte(s.AEAD)), spec...), s.IV...)
	default:
		dst = append(append(dst, byte(s.Cipher)), spec...)
	}
	return append(dst, s.Data...), nil
}

func readSKESK(body []byte) (Packet, error) {
	bad := malformed("symmetric-key session key")
	c := &cursor{b: body}
	s := &SymmetricKeySessionKey{Version: c.byte()}
	if c.bad {
		return nil, bad
	}
	if s.Version < 4 || s.Version > 6 {
		return &Unknown{Type: TagSymmetricKeySessionKey, Body: body}, nil
	}
	opaque := c.b
	params := c
	if s.Version == 6 {
		params = &cursor{b: c.take(int(c.byte()))}
	}
	s.Cipher = CipherAlgorithm(params.byte())
	if s.Version >= 5 {
		s.AEAD = AEADAlgorithm(params.byte())
	}
	scope := params
	if s.Version == 6 {
		scope = &cursor{b: params.take(int(params.byte()))}
	}
	spec, ok := readS2K(scope)
	if c.bad || params.bad || scope.bad {
		return nil, bad
	}
	s.S2K = *spec
	if !ok || (s.Version >= 5 && s.AEAD.NonceSize() == 0) {
		s.Opaque = opaque
		return s, nil
	}
	if s.Version == 6 && len(scope.b) != 0 {
		return nil, bad
	}
	if s.Version >= 5 {
		s.IV = params.take(s.AEAD.NonceSize())
		if params.bad || (params != c && len(params.b) != 0) || len(c.b) < 16 {
			return nil, bad
		}
	}
	s.Data = c.rest()
	return s, nil
}

// Literal is a literal data packet (RFC 9580 5.9).
type Literal struct {
	// Format is 'b' for binary, 'u' for UTF-8 text.
	Format byte
	// FileName and Date are not covered by signatures: do not trust them.
	FileName []byte
	Date     uint32
	Data     []byte
}

// Tag returns the packet type.
func (p *Literal) Tag() Tag { return TagLiteralData }

// AppendBody appends the packet body.
func (p *Literal) AppendBody(dst []byte) ([]byte, error) {
	if len(p.FileName) > 255 {
		return nil, malformed("literal data: file name")
	}
	dst = append(append(dst, p.Format, byte(len(p.FileName))), p.FileName...)
	return append(be32(dst, p.Date), p.Data...), nil
}

// ReadLiteralHeader reads the fields that precede the data of a literal data
// packet, from the body reader of a streamed one. What remains in body is the
// data. The returned Literal has no Data.
func ReadLiteralHeader(body io.Reader) (*Literal, error) {
	var b [2 + 255 + 4]byte
	if _, err := io.ReadFull(body, b[:2]); err != nil {
		return nil, truncated(err)
	}
	n := int(b[1])
	if _, err := io.ReadFull(body, b[2:2+n+4]); err != nil {
		return nil, truncated(err)
	}
	c := &cursor{b: b[2 : 2+n+4]}
	p := &Literal{Format: b[0], FileName: append([]byte{}, c.take(n)...)}
	p.Date = c.uint32()
	return p, nil
}

// Compressed is a compressed data packet (RFC 9580 5.6).
type Compressed struct {
	Algorithm CompressionAlgorithm
	Data      []byte
}

// Tag returns the packet type.
func (p *Compressed) Tag() Tag { return TagCompressedData }

// AppendBody appends the packet body.
func (p *Compressed) AppendBody(dst []byte) ([]byte, error) {
	return append(append(dst, byte(p.Algorithm)), p.Data...), nil
}

// UserID is a user ID packet (RFC 9580 5.11), by convention a name and an
// email address in UTF-8.
type UserID struct{ ID []byte }

// Tag returns the packet type.
func (p *UserID) Tag() Tag { return TagUserID }

// AppendBody appends the packet body.
func (p *UserID) AppendBody(dst []byte) ([]byte, error) { return append(dst, p.ID...), nil }

// UserAttribute is a user attribute packet (RFC 9580 5.12).
type UserAttribute struct {
	Subpackets []Attribute
}

// Attribute is one user attribute subpacket; type 1 is an image.
type Attribute struct {
	Type         uint8
	LengthOctets uint8
	Data         []byte
}

// Tag returns the packet type.
func (p *UserAttribute) Tag() Tag { return TagUserAttribute }

// AppendBody appends the packet body.
func (p *UserAttribute) AppendBody(dst []byte) ([]byte, error) {
	subs := make([]Subpacket, len(p.Subpackets))
	for i, a := range p.Subpackets {
		subs[i] = Subpacket{Type: SubpacketType(a.Type & 0x7f), Critical: a.Type&0x80 != 0, LengthOctets: a.LengthOctets, Data: a.Data}
	}
	return appendSubpackets(dst, subs)
}

func readUserAttribute(body []byte, l policy.Limits) (Packet, error) {
	subs, err := parseSubpackets(body, l.MaxSubpackets)
	if err != nil {
		return nil, err
	}
	if len(subs) == 0 {
		return nil, malformed("user attribute")
	}
	p := &UserAttribute{}
	for _, s := range subs {
		t := uint8(s.Type)
		if s.Critical {
			t |= 0x80
		}
		p.Subpackets = append(p.Subpackets, Attribute{Type: t, LengthOctets: s.LengthOctets, Data: s.Data})
	}
	return p, nil
}

// Encrypted is an encrypted data packet: symmetrically encrypted and integrity
// protected (RFC 9580 5.13), the older one without protection (5.7), or the
// LibrePGP AEAD encrypted data packet.
type Encrypted struct {
	// Type is TagIntegrityProtected, TagSymmetricallyEncrypted or
	// TagAEADEncrypted.
	Type Tag
	// Version is 1 or 2 for integrity protected data, 1 for AEAD encrypted
	// data, 0 for unprotected data.
	Version uint8
	Cipher  CipherAlgorithm
	AEAD    AEADAlgorithm
	// ChunkSize is the chunk size octet: a chunk is 1<<(ChunkSize+6) octets.
	ChunkSize uint8
	// Salt is the 32-octet salt of version 2; IV that of AEAD encrypted data.
	Salt []byte
	IV   []byte
	Data []byte
}

// Tag returns the packet type.
func (p *Encrypted) Tag() Tag { return p.Type }

// AppendBody appends the packet body.
func (p *Encrypted) AppendBody(dst []byte) ([]byte, error) {
	switch p.Type {
	case TagIntegrityProtected:
		dst = append(dst, p.Version)
		if p.Version == 2 {
			dst = append(dst, byte(p.Cipher), byte(p.AEAD), p.ChunkSize)
			dst = append(dst, p.Salt...)
		}
	case TagAEADEncrypted:
		dst = append(dst, p.Version, byte(p.Cipher), byte(p.AEAD), p.ChunkSize)
		dst = append(dst, p.IV...)
	}
	return append(dst, p.Data...), nil
}

func readEncrypted(tag Tag, body []byte) (Packet, error) {
	p := &Encrypted{Type: tag}
	c := &cursor{b: body}
	switch tag {
	case TagIntegrityProtected:
		p.Version = c.byte()
		if p.Version != 1 && p.Version != 2 && !c.bad {
			return &Unknown{Type: tag, Body: body}, nil
		}
		if p.Version == 2 {
			p.Cipher, p.AEAD, p.ChunkSize = CipherAlgorithm(c.byte()), AEADAlgorithm(c.byte()), c.byte()
			p.Salt = c.take(32)
		}
	case TagAEADEncrypted:
		p.Version = c.byte()
		if p.Version != 1 && !c.bad {
			return &Unknown{Type: tag, Body: body}, nil
		}
		p.Cipher, p.AEAD, p.ChunkSize = CipherAlgorithm(c.byte()), AEADAlgorithm(c.byte()), c.byte()
		if !c.bad && p.AEAD.NonceSize() == 0 {
			return &Unknown{Type: tag, Body: body}, nil
		}
		p.IV = c.take(p.AEAD.NonceSize())
	}
	p.Data = c.rest()
	if c.bad {
		return nil, malformed("encrypted data")
	}
	return p, nil
}

// Opaque is a packet whose content this layer does not interpret: marker,
// trust, padding and modification detection code packets.
type Opaque struct {
	Type Tag
	Body []byte
}

// Tag returns the packet type.
func (p *Opaque) Tag() Tag { return p.Type }

// AppendBody appends the body.
func (p *Opaque) AppendBody(dst []byte) ([]byte, error) { return append(dst, p.Body...), nil }

// Decode decodes one packet body. A type or version that is not decoded comes
// back as *Unknown. The zero Limits means the defaults. The result aliases
// body.
func Decode(tag Tag, body []byte, l policy.Limits) (Packet, error) {
	l = limits(l)
	switch tag {
	case TagPublicKey, TagPublicSubkey, TagSecretKey, TagSecretSubkey:
		c := &cursor{b: body}
		subkey := tag == TagPublicSubkey || tag == TagSecretSubkey
		pub, err := readPublic(c, subkey, l)
		if err != nil {
			return nil, err
		}
		if pub == nil {
			return &Unknown{Type: tag, Body: body}, nil
		}
		if tag == TagSecretKey || tag == TagSecretSubkey {
			// Without the length of the public part, the secret part of an
			// unknown version 3 or 4 algorithm cannot be found.
			if !pub.Known() && pub.Version < 5 {
				return &Unknown{Type: tag, Body: body}, nil
			}
			return readSecret(c, pub, l)
		}
		if len(c.b) != 0 {
			return nil, malformed("key: trailing data")
		}
		return pub, nil
	case TagSignature:
		return readSignature(body, l)
	case TagOnePassSignature:
		return readOnePass(body)
	case TagPublicKeySessionKey:
		return readPKESK(body)
	case TagSymmetricKeySessionKey:
		return readSKESK(body)
	case TagLiteralData:
		c := &cursor{b: body}
		p := &Literal{Format: c.byte()}
		p.FileName = c.take(int(c.byte()))
		p.Date = c.uint32()
		p.Data = c.rest()
		if c.bad {
			return nil, malformed("literal data")
		}
		return p, nil
	case TagCompressedData:
		if len(body) == 0 {
			return nil, malformed("compressed data")
		}
		return &Compressed{Algorithm: CompressionAlgorithm(body[0]), Data: body[1:]}, nil
	case TagUserID:
		return &UserID{ID: body}, nil
	case TagUserAttribute:
		return readUserAttribute(body, l)
	case TagSymmetricallyEncrypted, TagIntegrityProtected, TagAEADEncrypted:
		return readEncrypted(tag, body)
	case TagMarker, TagTrust, TagPadding, TagModificationDetection:
		return &Opaque{Type: tag, Body: body}, nil
	}
	return &Unknown{Type: tag, Body: body}, nil
}
