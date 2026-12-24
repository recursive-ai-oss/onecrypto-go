package openpgp

import (
	"bufio"
	"bytes"
	"io"
	"math"
	"slices"
	"strings"

	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

// binaryInput returns the binary form of data that may be armored.
func binaryInput(r io.Reader) (io.Reader, error) {
	br := bufio.NewReader(r)
	first, err := br.Peek(1)
	if err != nil {
		if err == io.EOF {
			return br, nil
		}
		return nil, err
	}
	if first[0]&0x80 != 0 {
		return br, nil
	}
	return packet.NewArmorReader(br, nil)
}

// ReadCertificates reads every certificate of r, which is binary or one
// armored block. The zero Limits means the defaults; the input is held in
// memory and may not exceed MaxContentSize. Self-signatures are not checked
// until a key is judged.
//
// Certificates of one primary key are read as one, at the place of the first,
// and so are copies of one subkey, user ID or user attribute in a certificate:
// with the signatures of all of them, so that a revocation in any copy holds,
// and with the secret key of any copy that has one. They are written back as
// one, so the keyring may hold fewer certificates than the input. Of two copies
// that protect the same secret differently, the first one's is kept.
func ReadCertificates(r io.Reader, l policy.Limits) (Keyring, error) {
	l = l.WithDefaults()
	in, err := binaryInput(r)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(in, min(l.MaxContentSize, math.MaxInt64-1)+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > l.MaxContentSize {
		return nil, limited("keyring size")
	}
	return certificates(data, l)
}

// ParseCertificates is ReadCertificates for data in memory.
func ParseCertificates(data []byte, l policy.Limits) (Keyring, error) {
	return ReadCertificates(bytes.NewReader(data), l)
}

// certificates groups the packets into transferable keys (RFC 9580 10.1).
func certificates(data []byte, l policy.Limits) (Keyring, error) {
	packets, err := packet.Parse(data, l)
	if err != nil {
		return nil, err
	}
	if packets, err = joinCopies(packets); err != nil {
		return nil, err
	}
	var out Keyring
	var cert *Certificate
	var sigs *[]*packet.Signature // where the next signature goes
	skipping := false             // inside a certificate of an unknown version
	for _, f := range packets {
		var key *Key
		switch p := f.Packet.(type) {
		case *packet.PublicKey:
			key = &Key{Public: p}
		case *packet.SecretKey:
			key = &Key{Public: &p.PublicKey, Secret: p}
		}
		tag := f.Packet.Tag()
		if key != nil {
			key.fingerprint, key.keyID = key.Public.Fingerprint(), key.Public.KeyID()
			key.memo = &keyMemo{}
		}
		switch {
		case key != nil && !key.Public.Subkey:
			skipping = false
			cert = &Certificate{Primary: key, junk: &junkMarks{}}
			key.cert = cert
			out = append(out, cert)
			sigs = &key.Signatures
		case key == nil && (tag == packet.TagPublicKey || tag == packet.TagSecretKey):
			// A key of an unknown version is left out, with what follows it.
			skipping, cert = true, nil
			continue
		case skipping:
			continue
		case tag == packet.TagMarker || tag == packet.TagTrust || tag == packet.TagPadding:
			continue
		case cert == nil:
			return nil, malformed("certificate: it does not start with a primary key")
		case key != nil:
			key.cert = cert
			cert.Subkeys = append(cert.Subkeys, key)
			sigs = &key.Signatures
		case tag == packet.TagPublicSubkey || tag == packet.TagSecretSubkey:
			sigs = nil // a subkey of an unknown version, and its signatures
		default:
			switch p := f.Packet.(type) {
			case *packet.UserID:
				u := &UserID{ID: string(p.ID)}
				cert.UserIDs = append(cert.UserIDs, u)
				sigs = &u.Signatures
			case *packet.UserAttribute:
				u := &UserID{Attribute: p}
				cert.UserIDs = append(cert.UserIDs, u)
				sigs = &u.Signatures
			case *packet.Signature:
				if sigs != nil {
					*sigs = append(*sigs, p)
				}
			case *packet.Unknown:
				// A signature of an unknown version is kept for writing back.
				if tag != packet.TagSignature && tag.Critical() {
					return nil, malformed("certificate: unexpected packet")
				}
			default:
				return nil, malformed("certificate: unexpected packet")
			}
		}
		cert.packets = append(cert.packets, f)
	}
	if len(out) == 0 {
		if skipping {
			return nil, unsupported("a primary key of this version")
		}
		return nil, malformed("certificate: no key")
	}
	return out, nil
}

// WriteTo writes the certificate that may be given to others, in binary form:
// without secret key data, whatever c holds, and without the signatures marked
// as not to be exported (see [Certificate.WithoutSecrets]). A secret subkey of
// a version that is not known is left out with its signatures.
// [Certificate.WriteSecretTo] writes the secret key.
func (c *Certificate) WriteTo(w io.Writer) (int64, error) { return c.writeTo(w, false, false) }

// WriteWithLocalTo is [Certificate.WriteTo] keeping the signatures that are
// marked as not to be exported, for a copy that stays with its maker, such as a
// local keyring. It writes no secret key data. What it writes must not be
// published.
func (c *Certificate) WriteWithLocalTo(w io.Writer) (int64, error) { return c.writeTo(w, false, true) }

// WriteSecretTo writes all that the certificate holds, in binary form: the
// secret key data and the signatures marked as not to be exported included.
// Secret keys without a passphrase are written unprotected.
func (c *Certificate) WriteSecretTo(w io.Writer) (int64, error) { return c.writeTo(w, true, true) }

func (c *Certificate) writeTo(w io.Writer, secret, local bool) (int64, error) {
	b, err := c.encode(secret, local)
	if err != nil {
		return 0, err
	}
	n, err := w.Write(b)
	return int64(n), err
}

// encode serialises the certificate, keeping the framing of the packets that
// are written whole.
func (c *Certificate) encode(secret, local bool) ([]byte, error) {
	var b []byte
	var err error
	leftOut := false // behind a subkey that is left out
	for _, f := range c.packets {
		switch f.Packet.Tag() {
		case packet.TagPublicSubkey, packet.TagUserID, packet.TagUserAttribute:
			leftOut = false
		case packet.TagSecretKey, packet.TagSecretSubkey:
			// A key of an unknown version: the public part cannot be told
			// apart. Its signatures go with it, or they would follow, and so
			// belong to, the component before it (RFC 9580 10.1.5).
			_, known := f.Packet.(*packet.SecretKey)
			leftOut = !known && !secret
		}
		if leftOut {
			continue
		}
		if s, ok := f.Packet.(*packet.Signature); ok && !local && !exportable(s) {
			continue
		}
		if s, ok := f.Packet.(*packet.SecretKey); ok && !secret {
			b, err = packet.AppendPacket(b, &s.PublicKey)
		} else {
			b, err = packet.Append(b, f)
		}
		if err != nil {
			return nil, err
		}
	}
	return b, nil
}

// WithoutSecrets returns the copy of the certificate that may be given to others:
// without secret key data, and without the signatures marked as not to be
// exported (RFC 9580 5.2.3.19), such as a local certification. It is what
// [Certificate.WriteTo] and [Certificate.Armored] write.
// [Certificate.WithoutSecretsWithLocal] keeps the marked signatures.
func (c *Certificate) WithoutSecrets() (*Certificate, error) { return c.public(false) }

// WithoutSecretsWithLocal is [Certificate.WithoutSecrets] keeping the signatures that are
// marked as not to be exported. It is for copies that stay with their maker,
// such as a local keyring: what it returns must not be published. Write it with
// [Certificate.WriteWithLocalTo]; [Certificate.WriteTo] leaves the marked
// signatures out again.
func (c *Certificate) WithoutSecretsWithLocal() (*Certificate, error) { return c.public(true) }

func (c *Certificate) public(local bool) (*Certificate, error) {
	b, err := c.encode(false, local)
	if err != nil {
		return nil, err
	}
	r, err := certificates(b, policy.Limits{MaxMPIBits: 1 << 16, MaxSubpackets: 1 << 20, MaxPacketSize: len(b)}.WithDefaults())
	if err != nil {
		return nil, err
	}
	return r[0], nil
}

// exportable reports whether s may be given to others (RFC 9580 5.2.3.19).
func exportable(s *packet.Signature) bool {
	v, ok := s.HashedSubpacket(packet.SubExportable)
	return !ok || len(v) == 0 || v[0] != 0
}

// Key returns the primary key or subkey with the fingerprint or the 8-octet
// key ID, or nil.
func (c *Certificate) Key(id []byte) *Key {
	for _, k := range c.Keys() {
		if matches(k, id) {
			return k
		}
	}
	return nil
}

func matches(k *Key, id []byte) bool {
	if len(id) == 8 {
		kid := k.KeyID()
		return bytes.Equal(kid[:], id)
	}
	if k.fingerprint != nil {
		return bytes.Equal(k.fingerprint, id)
	}
	return len(id) >= 16 && bytes.Equal(k.Fingerprint(), id)
}

// ByID returns the certificates with a key of the fingerprint or key ID.
func (r Keyring) ByID(id []byte) Keyring {
	return r.filter(func(c *Certificate) bool { return c.Key(id) != nil })
}

// ByUserID returns the certificates that carry exactly the user ID. Whether it
// is certified or revoked is not checked.
func (r Keyring) ByUserID(id string) Keyring {
	return r.filter(func(c *Certificate) bool {
		return slices.ContainsFunc(c.UserIDs, func(u *UserID) bool { return u.Attribute == nil && u.ID == id })
	})
}

// ByEmail returns the certificates with a user ID for the mail address,
// compared without regard to ASCII case. Whether it is certified or revoked is
// not checked.
func (r Keyring) ByEmail(address string) Keyring {
	return r.filter(func(c *Certificate) bool {
		return slices.ContainsFunc(c.UserIDs, func(u *UserID) bool { return u.Email() != "" && strings.EqualFold(u.Email(), address) })
	})
}

func (r Keyring) filter(keep func(*Certificate) bool) Keyring {
	var out Keyring
	for _, c := range r {
		if keep(c) {
			out = append(out, c)
		}
	}
	return out
}

// Email returns the mail address of a user ID of the usual form
// "Name <address>", or of one that is only an address, and "" otherwise.
func (u *UserID) Email() string {
	s := u.ID
	if i := strings.LastIndexByte(s, '<'); i >= 0 {
		if rest, ok := strings.CutSuffix(s[i+1:], ">"); ok && strings.Contains(rest, "@") {
			return rest
		}
		return ""
	}
	if strings.Count(s, "@") == 1 && !strings.ContainsAny(s, " \t") {
		return s
	}
	return ""
}
