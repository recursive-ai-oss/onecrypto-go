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

// ReadCertificates reads every certificate of r, which is binary or armored.
// Every public and private key block of armored input is read, with text
// allowed around them; other blocks after the first are passed over as text is.
// Each further key block must hold certificates. The zero Limits means the
// defaults; the certificates are held in memory and may not exceed
// MaxContentSize, nor armored input twice that and 1 MiB. Self-signatures are
// not checked until a key is judged.
//
// A key of an unknown version is left out with what follows it, and so is one
// that has no fingerprint, being too long for its version to have one.
//
// Certificates of one primary key are read as one, at the place of the first,
// and so are copies of one subkey, user ID or user attribute in a certificate:
// with the signatures of all of them, so that a revocation in any copy holds,
// and with the secret key of any copy that has one. They are written back as
// one, so the keyring may hold fewer certificates than the input. Of two copies
// that protect the same secret differently, the first one's is kept.
func ReadCertificates(r io.Reader, l policy.Limits) (Keyring, error) {
	l = l.WithDefaults()
	br := bufio.NewReader(r)
	first, err := br.Peek(1)
	if err != nil && err != io.EOF {
		return nil, err
	}
	most := min(l.MaxContentSize, math.MaxInt64-1)
	var data []byte
	if len(first) == 0 || first[0]&0x80 != 0 {
		data, err = io.ReadAll(io.LimitReader(br, most+1))
	} else {
		data, err = keyBlocks(br, most)
	}
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > l.MaxContentSize {
		return nil, limited("keyring size")
	}
	return certificates(data, l)
}

// keyBlocks returns the contents of the first armored block of br and of every
// key block after it, one after another, stopping once there are more than most
// octets. A block left unread could revoke what was read.
func keyBlocks(br *bufio.Reader, most int64) ([]byte, error) {
	// The armored input is bounded too: what stands around the blocks is read.
	raw := int64(math.MaxInt64)
	if most < (math.MaxInt64-1<<20)/2 {
		raw = 2*most + 1<<20
	}
	source := &io.LimitedReader{R: br, N: raw}
	br = bufio.NewReader(source)
	armor, err := packet.NewArmorReader(br, nil)
	var data []byte
	for further := false; ; further = true {
		var block []byte
		if err == nil {
			block, err = io.ReadAll(io.LimitReader(armor, most-int64(len(data))+1))
		}
		if source.N <= 0 {
			return nil, limited("keyring size")
		}
		if err != nil {
			return nil, err
		}
		// A block that starts with anything else would add to the certificate
		// before it, in a place where it may not be looked at.
		if further && (len(block) == 0 || !startsWithKey(block)) {
			return nil, malformed("keyring: a key block that does not start with a key")
		}
		data = append(data, block...)
		if int64(len(data)) > most {
			return data, nil
		}
		for {
			line, err := startOfLine(br)
			if source.N <= 0 {
				return nil, limited("keyring size")
			}
			if err == io.EOF {
				return data, nil
			}
			if err != nil {
				return nil, err
			}
			// Files put one after another may each start with a byte order mark.
			if line = strings.TrimPrefix(line, "\ufeff"); line == armoredPublicKey || line == armoredPrivateKey {
				armor, err = packet.NewArmorReader(armorAfter(line, br), nil)
				if err != nil {
					return nil, err
				}
				break
			}
		}
	}
}

// startsWithKey reports whether the first packet of block, markers aside, is a
// primary key.
func startsWithKey(block []byte) bool {
	r := packet.NewReader(bytes.NewReader(block))
	for {
		h, body, err := r.Next()
		if err != nil {
			return false
		}
		if h.Tag != packet.TagMarker {
			return h.Tag == packet.TagPublicKey || h.Tag == packet.TagSecretKey
		}
		if _, err := io.Copy(io.Discard, body); err != nil {
			return false
		}
	}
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
		// RFC 9580 5.5.4: a key is named by its fingerprint. Without one it
		// could be taken for any other that has none.
		case key != nil && len(key.fingerprint) == 0:
			if !key.Public.Subkey {
				skipping, cert = true, nil
			}
			sigs = nil
			continue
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
			return nil, unsupported("a primary key of this version or size")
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
