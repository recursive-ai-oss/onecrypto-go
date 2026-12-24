package openpgp

// Changing certificates. An edit works on the packets of the certificate and
// reads the result again.

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/rand"
	"io"
	"slices"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/stdpolicy"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

var errNotOfCertificate = errs.New(errs.ErrWrongKey, "openpgp: not a part of the certificate")

func editDefaults(opts *EditOptions) EditOptions {
	var o EditOptions
	if opts != nil {
		o = *opts
	}
	if o.Policy == nil {
		o.Policy = stdpolicy.Get()
	}
	if o.Time.IsZero() {
		o.Time = time.Now()
	}
	if o.Rand == nil {
		o.Rand = rand.Reader
	}
	return o
}

// certificateOf reads the packets of one certificate.
func certificateOf(list []*packet.Framed) (*Certificate, error) {
	var b []byte
	var err error
	for _, f := range list {
		if b, err = packet.Append(b, f); err != nil {
			return nil, err
		}
	}
	// What was read once, or made here, is not held to the reading limits
	// again.
	ring, err := certificates(b, policy.Limits{MaxMPIBits: 1 << 16, MaxSubpackets: 1 << 20, MaxPacketSize: len(b) + 1, MaxPackets: 1 << 30}.WithDefaults())
	if err != nil {
		return nil, err
	}
	if len(ring) != 1 {
		return nil, malformed("certificate")
	}
	return ring[0], nil
}

// replace makes list the packets of c. Keys keep their identity.
func (c *Certificate) replace(list []*packet.Framed) error {
	n, err := certificateOf(list)
	if err != nil {
		return err
	}
	old := c.Keys()
	keep := func(k *Key) *Key {
		for _, o := range old {
			if bytes.Equal(o.fingerprint, k.fingerprint) {
				*o = *k
				k = o
				break
			}
		}
		k.cert = c
		return k
	}
	primary := keep(n.Primary)
	var subkeys []*Key
	for _, k := range n.Subkeys {
		subkeys = append(subkeys, keep(k))
	}
	c.Primary, c.Subkeys, c.UserIDs, c.packets, c.junk = primary, subkeys, n.UserIDs, n.packets, n.junk
	return nil
}

// component is a key or user ID of a certificate with the signatures that
// follow it.
type component struct {
	head *packet.Framed
	id   string // says which component it is
	sigs []*packet.Framed
}

func components(list []*packet.Framed) ([]*component, error) {
	var out []*component
	for _, f := range list {
		var id string
		switch p := f.Packet.(type) {
		case *packet.PublicKey:
			id = "k" + string(p.Fingerprint())
		case *packet.SecretKey:
			id = "k" + string(p.Fingerprint())
		case *packet.UserID:
			id = "u" + string(p.ID)
		case *packet.UserAttribute:
			b, err := p.AppendBody(nil)
			if err != nil {
				return nil, err
			}
			id = "a" + string(b)
		default:
			t := p.Tag()
			if t == packet.TagPublicSubkey || t == packet.TagSecretSubkey {
				b, err := p.AppendBody(nil)
				if err != nil {
					return nil, err
				}
				id = "x" + string(b)
				break
			}
			if len(out) == 0 {
				return nil, malformed("certificate")
			}
			out[len(out)-1].sigs = append(out[len(out)-1].sigs, f)
			continue
		}
		out = append(out, &component{head: f, id: id})
	}
	return out, nil
}

func flatten(list []*component) []*packet.Framed {
	var out []*packet.Framed
	for _, c := range list {
		out = append(append(out, c.head), c.sigs...)
	}
	return out
}

func isSubkeyComponent(c *component) bool {
	t := c.head.Packet.Tag()
	return t == packet.TagPublicSubkey || t == packet.TagSecretSubkey
}

// addComponent puts a user ID ahead of the subkeys and a subkey at the end.
func addComponent(list []*component, c *component) []*component {
	if isSubkeyComponent(c) {
		return append(list, c)
	}
	i := slices.IndexFunc(list, isSubkeyComponent)
	if i < 0 {
		i = len(list)
	}
	return slices.Insert(list, i, c)
}

// editor makes signatures of one certificate's primary key.
type editor struct {
	c    *Certificate
	o    EditOptions
	key  *signing
	list []*component
}

func (e *editor) chooseHash() error {
	pub, err := publicKey(e.key.key.Public)
	if err != nil {
		return err
	}
	h := defaultDigest(pub)
	id, name, err := writeHash(h)
	if err != nil {
		return err
	}
	e.key.hash, e.key.id = h, id
	return e.o.Policy.Check(name, policy.UseSign, e.o.Time).Err()
}

// edit prepares a change that the primary key has to sign.
func (c *Certificate) edit(opts *EditOptions) (*editor, error) {
	o := editDefaults(opts)
	if _, err := writableKey(c.Primary.Public, o.Policy, o.Time); err != nil {
		return nil, err
	}
	if c.Primary.Public.Version == 5 && !o.LibrePGP {
		return nil, errLibrePGPKey
	}
	e := &editor{c: c, o: o, key: &signing{key: c.Primary}}
	if err := e.chooseHash(); err != nil {
		return nil, err
	}
	if err := e.key.private(o.Key, newUnlocker(o.Passphrase, &budget{})); err != nil {
		return nil, err
	}
	var err error
	e.list, err = components(c.packets)
	return e, err
}

func (e *editor) apply() error { return e.c.replace(flatten(e.list)) }

// signature signs the primary key and the subkey or user ID, if any, with the
// given signer, and verifies what it made.
func (e *editor) signature(by *signing, typ packet.SignatureType, sub *Key, user *UserID, unhashed []packet.Subpacket, hashed ...packet.Subpacket) (*packet.Signature, error) {
	s, err := newSignature(by.key.Public, typ, by.id, e.o.Time, e.o.Rand, hashed...)
	if err != nil {
		return nil, err
	}
	s.Unhashed = append(s.Unhashed, unhashed...)
	h, err := by.digest(s)
	if err != nil {
		return nil, err
	}
	primary := e.key.key
	if e.c != nil {
		primary = e.c.Primary
	}
	data, err := signedKey(primary, s, sub, user)
	if err != nil {
		return nil, err
	}
	h.Write(data)
	if err := trailer(h, s, nil); err != nil {
		return nil, err
	}
	o := SignOptions{Policy: e.o.Policy, Time: e.o.Time, Rand: e.o.Rand}
	if err := by.sign(&o, s, h, h.Sum(nil)); err != nil {
		return nil, err
	}
	return s, nil
}

func (e *editor) selfSign(typ packet.SignatureType, sub *Key, user *UserID, hashed ...packet.Subpacket) (*packet.Signature, error) {
	return e.signature(e.key, typ, sub, user, nil, hashed...)
}

// backSignature is the signature by which a signing subkey agrees to its
// binding (RFC 9580 5.2.1.9).
func (e *editor) backSignature(by *signing, sub *Key) (packet.Subpacket, error) {
	s, err := e.signature(by, packet.SigPrimaryKeyBinding, sub, nil, nil)
	if err != nil {
		return packet.Subpacket{}, err
	}
	body, err := s.AppendBody(nil)
	return subpacket(packet.SubEmbeddedSignature, false, body...), err
}

// newSubkey generates a subkey and its binding.
func (e *editor) newSubkey(t KeyType, usage Usage, lifetime uint32, passphrase []byte) (packet.Packet, *packet.Signature, error) {
	encrypt := usage&(UsageEncryptCommunications|UsageEncryptStorage) != 0
	signs := usage&(UsageSign|UsageAuthenticate) != 0
	if encrypt == signs || usage&UsageCertify != 0 {
		return nil, nil, malformed("call: a subkey signs or authenticates, or else it encrypts")
	}
	k, err := generateMaterial(t, encrypt, e.o.Rand)
	if err != nil {
		return nil, nil, err
	}
	created := e.o.Time.Unix()
	p, public, err := k.packetFor(e.key.key.Public.Version, true, uint32(created), passphrase, e.o.Rand)
	if err != nil {
		return nil, nil, err
	}
	sub := &Key{Public: public}
	hashed := []packet.Subpacket{subpacket(packet.SubKeyFlags, true, usageFlags(usage))}
	if lifetime != 0 {
		hashed = append(hashed, subpacket(packet.SubKeyExpirationTime, true, be32(lifetime)...))
	}
	if usage&UsageSign != 0 {
		by := &signing{key: sub, signer: k.signer}
		pub, err := publicKey(public)
		if err != nil {
			return nil, nil, err
		}
		by.hash = defaultDigest(pub)
		if by.id, _, err = writeHash(by.hash); err != nil {
			return nil, nil, err
		}
		back, err := e.backSignature(by, sub)
		if err != nil {
			return nil, nil, err
		}
		hashed = append(hashed, back)
	}
	s, err := e.selfSign(packet.SigSubkeyBinding, sub, nil, hashed...)
	return p, s, err
}

// judge looks at the certificate at the time of the edit.
func (e *editor) judge() *judge { return e.c.judge(e.o.Time, e.o.Time, e.o.Policy) }

// current returns the self-signature in force on a part of the certificate.
func (e *editor) current(sub *Key, user *UserID) *packet.Signature {
	j := e.judge()
	switch {
	case sub != nil:
		return j.inForce(sub.Signatures, sub, nil, packet.SigSubkeyBinding)
	case user != nil:
		return j.inForce(user.Signatures, nil, user, certificationTypes...)
	}
	return j.inForce(e.c.Primary.Signatures, nil, nil, packet.SigDirectKey)
}

// revoked reports whether a user ID is revoked and not certified again.
func (e *editor) revoked(u *UserID) bool { return e.judge().userBinding(u) == nil }

// reissue makes a self-signature that takes the place of old: the same hashed
// subpackets, except those given in set, which replace theirs, and those of a
// type in drop.
func (e *editor) reissue(old *packet.Signature, sub *Key, user *UserID, set []packet.Subpacket, drop ...packet.SubpacketType) (*packet.Signature, error) {
	drop = append(drop, packet.SubCreationTime, packet.SubIssuerFingerprint, packet.SubIssuerKeyID)
	for _, s := range set {
		drop = append(drop, s.Type)
	}
	var hashed, unhashed []packet.Subpacket
	for _, s := range old.Hashed {
		if !slices.Contains(drop, s.Type) {
			hashed = append(hashed, s)
		}
	}
	for _, s := range old.Unhashed {
		if s.Type == packet.SubEmbeddedSignature && !slices.Contains(drop, s.Type) {
			unhashed = append(unhashed, s)
		}
	}
	return e.signature(e.key, old.Type, sub, user, unhashed, append(hashed, set...)...)
}

// componentOf finds the component of a key, or of the user ID at index i.
func (e *editor) componentOf(k *Key) *component {
	id := "k" + string(k.fingerprint)
	for _, c := range e.list {
		if c.id == id {
			return c
		}
	}
	return nil
}

func (e *editor) userComponent(u *UserID) *component {
	i := slices.Index(e.c.UserIDs, u)
	for _, c := range e.list {
		if c.id[0] == 'u' || c.id[0] == 'a' {
			if i == 0 {
				return c
			}
			i--
		}
	}
	return nil
}

// put adds a signature ahead of those of the component, so that of two made in
// the same second the new one is read first. A self-signature that it
// supersedes and that was made in that second is dropped, as nothing else
// would tell them apart.
func put(c *component, s, superseded *packet.Signature) {
	if superseded != nil {
		a, _ := superseded.CreationTime()
		b, _ := s.CreationTime()
		if a == b {
			c.sigs = slices.DeleteFunc(c.sigs, func(f *packet.Framed) bool { return f.Packet == superseded })
		}
	}
	c.sigs = slices.Insert(c.sigs, 0, &packet.Framed{Packet: s})
}

// userID finds a user ID by its text.
func (c *Certificate) userID(id string) (*UserID, error) {
	for _, u := range c.UserIDs {
		if u.Attribute == nil && u.ID == id {
			return u, nil
		}
	}
	return nil, errNotOfCertificate
}

// update re-issues the self-signature of a part of the certificate.
func (e *editor) update(sub *Key, user *UserID, set []packet.Subpacket, drop ...packet.SubpacketType) error {
	old := e.current(sub, user)
	if old == nil {
		return malformed("certificate: no self-signature to renew")
	}
	s, err := e.reissue(old, sub, user, set, drop...)
	if err != nil {
		return err
	}
	var at *component
	switch {
	case sub != nil:
		at = e.componentOf(sub)
	case user != nil:
		at = e.userComponent(user)
	default:
		at = e.componentOf(e.c.Primary)
	}
	put(at, s, old)
	return nil
}

// updatePrimary re-issues every signature that describes the primary key: the
// direct key signature, when there is one, and the certification of every
// user ID in force.
func (e *editor) updatePrimary(set []packet.Subpacket, drop ...packet.SubpacketType) error {
	done := false
	if e.current(nil, nil) != nil {
		if err := e.update(nil, nil, set, drop...); err != nil {
			return err
		}
		done = true
	}
	// Version 6 keys keep these on the direct key signature alone.
	if e.c.Primary.Public.Version < 6 || !done {
		for _, u := range e.c.UserIDs {
			if u.Attribute != nil || e.revoked(u) {
				continue
			}
			if err := e.update(nil, u, set, drop...); err != nil {
				return err
			}
			done = true
		}
	}
	if !done {
		return malformed("certificate: no self-signature to renew")
	}
	return nil
}

// primaryUser is the user ID that describes the certificate, or nil.
func (e *editor) primaryUser() (*UserID, *packet.Signature) {
	_, b := e.judge().primary()
	for _, u := range e.c.UserIDs {
		if b.user != nil && slices.Contains(u.Signatures, b.user) {
			return u, b.user
		}
	}
	return nil, nil
}

// AddUserID certifies another user ID. The primary user ID stays what it was,
// unless EditOptions.Primary asks for the new one.
func (c *Certificate) AddUserID(id string, opts *EditOptions) error {
	e, err := c.edit(opts)
	if err != nil {
		return err
	}
	if _, err := c.userID(id); err == nil || id == "" {
		return malformed("call: an empty or repeated user ID")
	}
	_, binding := e.judge().primary()
	var hashed []packet.Subpacket
	if c.Primary.Public.Version < 6 {
		// What describes the key goes on every certification.
		for _, t := range []packet.SubpacketType{packet.SubKeyFlags, packet.SubKeyExpirationTime, packet.SubPreferredSymmetric,
			packet.SubPreferredHash, packet.SubPreferredCompression, packet.SubKeyServerPreferences, packet.SubFeatures, packet.SubPreferredAEADSuites} {
			if s := binding.from(c.Primary.Public.Version, t); s != nil {
				v, _ := s.HashedSubpacket(t)
				hashed = append(hashed, subpacket(t, t == packet.SubKeyFlags || t == packet.SubKeyExpirationTime, v...))
			}
		}
	}
	if e.o.Primary {
		hashed = append(hashed, subpacket(packet.SubPrimaryUserID, false, 1))
		if err := e.unmarkPrimary(nil); err != nil {
			return err
		}
	} else if u, s := e.primaryUser(); u != nil {
		// Without a mark the newest certification would make the new one the
		// primary user ID.
		if _, marked := s.HashedSubpacket(packet.SubPrimaryUserID); !marked {
			if err := e.update(nil, u, []packet.Subpacket{subpacket(packet.SubPrimaryUserID, false, 1)}); err != nil {
				return err
			}
		}
	}
	s, err := e.selfSign(packet.SigPositiveCertification, nil, &UserID{ID: id}, hashed...)
	if err != nil {
		return err
	}
	e.list = addComponent(e.list, &component{
		head: &packet.Framed{Packet: &packet.UserID{ID: []byte(id)}}, id: "u" + id,
		sigs: []*packet.Framed{{Packet: s}},
	})
	return e.apply()
}

// unmarkPrimary takes the primary mark off every user ID but keep.
func (e *editor) unmarkPrimary(keep *UserID) error {
	for _, u := range e.c.UserIDs {
		if u == keep || u.Attribute != nil || e.revoked(u) {
			continue
		}
		if s := e.current(nil, u); s != nil {
			if v, ok := s.HashedSubpacket(packet.SubPrimaryUserID); ok && len(v) == 1 && v[0] != 0 {
				if err := e.update(nil, u, nil, packet.SubPrimaryUserID); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// SetPrimaryUserID marks the user ID as the primary one.
func (c *Certificate) SetPrimaryUserID(id string, opts *EditOptions) error {
	e, err := c.edit(opts)
	if err != nil {
		return err
	}
	u, err := c.userID(id)
	if err != nil {
		return err
	}
	if e.revoked(u) {
		return errs.New(errs.ErrPolicy, "openpgp: the user ID is revoked")
	}
	if err := e.unmarkPrimary(u); err != nil {
		return err
	}
	if err := e.update(nil, u, []packet.Subpacket{subpacket(packet.SubPrimaryUserID, false, 1)}); err != nil {
		return err
	}
	return e.apply()
}

// RemoveUserID takes the user ID and its signatures out of the certificate.
// Copies others hold keep it: publish a revocation with [Certificate.RevokeUserID]
// to withdraw it.
func (c *Certificate) RemoveUserID(id string) error {
	u, err := c.userID(id)
	if err != nil {
		return err
	}
	if c.Primary.Public.Version < 6 && len(c.UserIDs) == 1 {
		return errs.New(errs.ErrPolicy, "openpgp: a version 4 certificate needs a user ID")
	}
	list, err := components(c.packets)
	if err != nil {
		return err
	}
	at := (&editor{c: c, list: list}).userComponent(u)
	return c.replace(flatten(slices.DeleteFunc(list, func(x *component) bool { return x == at })))
}

// RemoveSubkey takes a subkey and its signatures out of the certificate.
func (c *Certificate) RemoveSubkey(k *Key) error {
	if !slices.Contains(c.Subkeys, k) {
		return errNotOfCertificate
	}
	list, err := components(c.packets)
	if err != nil {
		return err
	}
	at := (&editor{c: c, list: list}).componentOf(k)
	return c.replace(flatten(slices.DeleteFunc(list, func(x *component) bool { return x == at })))
}

func revocationReason(r RevocationReason) (packet.Subpacket, error) {
	if len(r.Text) > 1<<16 {
		return packet.Subpacket{}, limited("revocation text")
	}
	return subpacket(packet.SubReasonForRevocation, false, append([]byte{r.Code}, r.Text...)...), nil
}

// revocation signs a revocation of a part of the certificate.
func (e *editor) revocation(typ packet.SignatureType, sub *Key, user *UserID, r RevocationReason) (*packet.Signature, error) {
	reason, err := revocationReason(r)
	if err != nil {
		return nil, err
	}
	return e.selfSign(typ, sub, user, reason)
}

// RevokeUserID revokes a user ID.
func (c *Certificate) RevokeUserID(id string, reason RevocationReason, opts *EditOptions) error {
	e, err := c.edit(opts)
	if err != nil {
		return err
	}
	u, err := c.userID(id)
	if err != nil {
		return err
	}
	s, err := e.revocation(packet.SigCertificationRevocation, nil, u, reason)
	if err != nil {
		return err
	}
	put(e.userComponent(u), s, nil)
	return e.apply()
}

// Revoke revokes a key of the certificate; revoking the primary key revokes
// the certificate.
func (c *Certificate) Revoke(k *Key, reason RevocationReason, opts *EditOptions) error {
	if k == nil || k.cert != c {
		return errNotOfCertificate
	}
	e, err := c.edit(opts)
	if err != nil {
		return err
	}
	typ, sub := packet.SigKeyRevocation, (*Key)(nil)
	if k != c.Primary {
		typ, sub = packet.SigSubkeyRevocation, k
	}
	s, err := e.revocation(typ, sub, nil, reason)
	if err != nil {
		return err
	}
	put(e.componentOf(k), s, nil)
	return e.apply()
}

// RevocationSignature makes a revocation of the certificate to keep for later,
// without applying it: one signature packet, which [Certificate.AddRevocation]
// applies. Whoever holds it can revoke the certificate.
func (c *Certificate) RevocationSignature(reason RevocationReason, opts *EditOptions) ([]byte, error) {
	e, err := c.edit(opts)
	if err != nil {
		return nil, err
	}
	s, err := e.revocation(packet.SigKeyRevocation, nil, nil, reason)
	if err != nil {
		return nil, err
	}
	return packet.AppendPacket(nil, s)
}

// AddRevocation applies a revocation of the certificate, binary or armored,
// made by its primary key. It is verified first.
func (c *Certificate) AddRevocation(revocation []byte) error {
	br := bufio.NewReader(bytes.NewReader(revocation))
	in, err := binaryInput(br)
	if err != nil {
		return err
	}
	v := newVerifier(nil)
	list, err := v.signatures(in)
	if err != nil {
		return err
	}
	// One block is taken. A further one, left unread, could revoke too.
	for {
		line, err := startOfLine(br)
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if blockHeader(strings.TrimPrefix(line, "\ufeff")) {
			return malformed("revocation: more than one armored block")
		}
	}
	parts, err := components(c.packets)
	if err != nil {
		return err
	}
	e := &editor{c: c, list: parts}
	for _, p := range list {
		if p.sig.Type != packet.SigKeyRevocation {
			return malformed("call: not a key revocation")
		}
		if err := verifyKeySignature(c.Primary, c.Primary, p.sig, nil, nil, v.opts.Policy, v.now); err != nil {
			return err
		}
		put(e.componentOf(c.Primary), p.sig, nil)
	}
	return e.apply()
}

// AddSubkey generates and binds a subkey of the type for the usage, which is
// either encryption or signing and authentication. It expires at
// EditOptions.Expires, if set, and is protected with
// EditOptions.NewPassphrase.
func (c *Certificate) AddSubkey(t KeyType, usage Usage, opts *EditOptions) (*Key, error) {
	e, err := c.edit(opts)
	if err != nil {
		return nil, err
	}
	if e.o.NewPassphrase == nil && slices.ContainsFunc(c.Keys(), locked) {
		// An unprotected key next to protected ones would be a surprise.
		if e.o.Passphrase == nil {
			return nil, errNoPassphrase
		}
		if e.o.NewPassphrase, err = e.o.Passphrase(c.Primary); err != nil {
			return nil, errs.Wrap(errs.ErrPassphrase, "openpgp: no passphrase", err)
		}
	}
	lifetime, err := lifetimeUntil(e.o.Time, e.o.Expires)
	if err != nil {
		return nil, err
	}
	p, s, err := e.newSubkey(t, usage, lifetime, e.o.NewPassphrase)
	if err != nil {
		return nil, err
	}
	e.list = addComponent(e.list, &component{head: &packet.Framed{Packet: p}, sigs: []*packet.Framed{{Packet: s}}})
	if err := e.apply(); err != nil {
		return nil, err
	}
	return c.Subkeys[len(c.Subkeys)-1], nil
}

func locked(k *Key) bool { return k.Secret != nil && k.Secret.Protection.Usage != 0 }

func lifetimeOf(d time.Duration) (uint32, error) {
	s := int64(d / time.Second)
	if d < 0 || s > 1<<32-1 || d != 0 && s == 0 {
		return 0, malformed("call: this lifetime cannot be written")
	}
	return uint32(s), nil
}

// lifetimeUntil is the lifetime of a key created at from that expires at
// until, zero for never.
func lifetimeUntil(from, until time.Time) (uint32, error) {
	if until.IsZero() {
		return 0, nil
	}
	if until.Unix() <= from.Unix() {
		return 0, malformed("call: a key cannot expire before it was created")
	}
	return lifetimeOf(time.Duration(until.Unix()-from.Unix()) * time.Second)
}

// SetExpiry changes when a key of the certificate expires. A zero expires
// means never.
func (c *Certificate) SetExpiry(k *Key, expires time.Time, opts *EditOptions) error {
	if k == nil || k.cert != c {
		return errNotOfCertificate
	}
	e, err := c.edit(opts)
	if err != nil {
		return err
	}
	lifetime, err := lifetimeUntil(k.Created(), expires)
	if err != nil {
		return err
	}
	var set []packet.Subpacket
	var drop []packet.SubpacketType
	if lifetime != 0 {
		set = append(set, subpacket(packet.SubKeyExpirationTime, true, be32(lifetime)...))
	} else {
		drop = append(drop, packet.SubKeyExpirationTime)
	}
	if k == c.Primary {
		err = e.updatePrimary(set, drop...)
	} else {
		err = e.update(k, nil, set, drop...)
	}
	if err != nil {
		return err
	}
	return e.apply()
}

// SetUsage changes what a key of the certificate may do. The primary key
// always certifies. Letting a subkey sign takes its secret data.
func (c *Certificate) SetUsage(k *Key, usage Usage, opts *EditOptions) error {
	if k == nil || k.cert != c {
		return errNotOfCertificate
	}
	e, err := c.edit(opts)
	if err != nil {
		return err
	}
	if k == c.Primary {
		usage |= UsageCertify
	} else if usage&UsageCertify != 0 {
		return malformed("call: a subkey does not certify")
	}
	var all Usage = UsageCertify | UsageSign | UsageEncryptCommunications | UsageEncryptStorage | UsageAuthenticate
	// A signature without flags stands for what the algorithm can do.
	if usage&^grantable(k, usageFlags(all)) != 0 {
		return errs.New(errs.ErrPolicy, "openpgp: the key's algorithm cannot do that")
	}
	set := []packet.Subpacket{subpacket(packet.SubKeyFlags, true, usageFlags(usage))}
	switch {
	case k == c.Primary:
		err = e.updatePrimary(set)
	default:
		old := e.current(k, nil)
		if old == nil {
			return malformed("certificate: no binding to renew")
		}
		if usage&UsageSign != 0 && !e.judge().backSignature(old, k) {
			sk, err := signingWithout(k, e.o.Time, e.o.Policy)
			if err != nil {
				return err
			}
			if err := sk.private(nil, newUnlocker(e.o.Passphrase, &budget{})); err != nil {
				return err
			}
			back, err := e.backSignature(sk, k)
			if err != nil {
				return err
			}
			set = append(set, back)
		}
		err = e.update(k, nil, set)
	}
	if err != nil {
		return err
	}
	return e.apply()
}

// grantable is what the key's algorithm lets flags grant.
func grantable(k *Key, flags byte) Usage {
	return usage(k, &packet.Signature{Hashed: []packet.Subpacket{subpacket(packet.SubKeyFlags, false, flags)}})
}

// signingWithout is the signing of a subkey that may not sign yet.
func signingWithout(k *Key, at time.Time, p *policy.Policy) (*signing, error) {
	pub, err := writableKey(k.Public, p, at)
	if err != nil {
		return nil, err
	}
	s := &signing{key: k, hash: defaultDigest(pub)}
	s.id, _, err = writeHash(s.hash)
	return s, err
}

// Preferences are the algorithms a certificate asks to be sent, best first.
// A nil list leaves that preference as it is.
type Preferences struct {
	Hashes      []packet.HashAlgorithm
	Ciphers     []packet.CipherAlgorithm
	Compression []packet.CompressionAlgorithm
}

func octets[T ~uint8](list []T) []byte {
	b := make([]byte, len(list))
	for i, v := range list {
		b[i] = byte(v)
	}
	return b
}

// SetPreferences changes the algorithm preferences. Digests and ciphers that
// are never written cannot be asked for.
func (c *Certificate) SetPreferences(p Preferences, opts *EditOptions) error {
	e, err := c.edit(opts)
	if err != nil {
		return err
	}
	var set []packet.Subpacket
	if p.Hashes != nil {
		if slices.ContainsFunc(p.Hashes, weakHash) {
			return errs.New(errs.ErrPolicy, "openpgp: a broken digest cannot be preferred")
		}
		set = append(set, subpacket(packet.SubPreferredHash, false, octets(p.Hashes)...))
	}
	if p.Ciphers != nil {
		if slices.ContainsFunc(p.Ciphers, func(c packet.CipherAlgorithm) bool { return !isModern(c) }) {
			return errs.New(errs.ErrPolicy, "openpgp: a cipher that is never written cannot be preferred")
		}
		set = append(set, subpacket(packet.SubPreferredSymmetric, false, octets(p.Ciphers)...))
	}
	if p.Compression != nil {
		set = append(set, subpacket(packet.SubPreferredCompression, false, octets(p.Compression)...))
	}
	if err := e.updatePrimary(set); err != nil {
		return err
	}
	return e.apply()
}

func weakHash(h packet.HashAlgorithm) bool {
	return h == packet.MD5 || h == packet.SHA1 || h == packet.RIPEMD160
}

// Refresh re-issues the self-signatures and bindings in force with today's
// digests, takes broken algorithms out of the preferences and, unless
// EditOptions.NoNewSubkey is set, adds an encryption subkey when there is
// none.
func (c *Certificate) Refresh(opts *EditOptions) error {
	e, err := c.edit(opts)
	if err != nil {
		return err
	}
	_, binding := e.judge().primary()
	var set []packet.Subpacket
	clean := func(t packet.SubpacketType, fallback []byte, bad func(byte) bool) {
		s := binding.from(c.Primary.Public.Version, t)
		if s == nil {
			return
		}
		v, _ := s.HashedSubpacket(t)
		kept := slices.DeleteFunc(slices.Clone(v), bad)
		if len(kept) == 0 {
			kept = fallback
		}
		set = append(set, subpacket(t, false, kept...))
	}
	clean(packet.SubPreferredHash, preferredHashes, func(h byte) bool { return weakHash(packet.HashAlgorithm(h)) })
	clean(packet.SubPreferredSymmetric, preferredCiphers, func(x byte) bool { return !isModern(packet.CipherAlgorithm(x)) })
	if err := e.updatePrimary(set); err != nil {
		return err
	}
	for _, k := range c.Subkeys {
		j := e.judge()
		if primary, _ := j.primary(); !j.subkey(k, primary).Valid {
			continue
		}
		if err := e.update(k, nil, nil); err != nil {
			return err
		}
	}
	if err := e.apply(); err != nil {
		return err
	}
	if e.o.NoNewSubkey || len(c.EncryptionKeys(e.o.Time, e.o.Policy)) > 0 {
		return nil
	}
	t, ok := keyTypeOf(c.Primary.Public)
	if !ok {
		return unsupported("adding a subkey next to this primary key")
	}
	_, err = c.AddSubkey(t, UsageEncryptCommunications|UsageEncryptStorage, opts)
	return err
}

// keyTypeOf is the key type whose subkeys go with the primary key.
func keyTypeOf(k *packet.PublicKey) (KeyType, bool) {
	switch k.Algorithm {
	case packet.Ed25519:
		return Curve25519, true
	case packet.Ed448:
		return Curve448, true
	case packet.MLDSA65Ed25519:
		return MLDSA65Ed25519, true
	case packet.MLDSA87Ed448:
		return MLDSA87Ed448, true
	case packet.SLHDSASHAKE128s:
		return SLHDSA128s, true
	case packet.SLHDSASHAKE128f:
		return SLHDSA128f, true
	case packet.SLHDSASHAKE256s:
		return SLHDSA256s, true
	case packet.EdDSALegacy:
		return Curve25519Legacy, slices.Equal(k.Curve, oidEd25519)
	case packet.RSA:
		return RSA3072, true
	case packet.ECDSA:
		switch {
		case slices.Equal(k.Curve, oidP256):
			return NISTP256, true
		case slices.Equal(k.Curve, oidP384):
			return NISTP384, true
		case slices.Equal(k.Curve, oidP521):
			return NISTP521, true
		}
	}
	return 0, false
}

// Certification says how a certification of another certificate is made (RFC
// 9580 5.2.1 and 5.2.3).
type Certification struct {
	// Type is SigGenericCertification through SigPositiveCertification. Zero
	// means generic.
	Type packet.SignatureType
	// Local marks a certification that is not to be exported.
	Local bool
	// Irrevocable marks one that cannot be revoked.
	Irrevocable bool
	// TrustDepth and TrustAmount make the certified key a trusted introducer.
	TrustDepth, TrustAmount uint8
	// Regex limits that trust to user IDs it matches.
	Regex string
	// Lifetime sets when the certification expires. Zero means never.
	Lifetime time.Duration
}

// Certify signs a user ID of another certificate with this one's primary key.
// EditOptions.Certification says how.
func (c *Certificate) Certify(other *Certificate, userID string, opts *EditOptions) error {
	var how Certification
	if opts != nil && opts.Certification != nil {
		how = *opts.Certification
	}
	if how.Type == 0 {
		how.Type = packet.SigGenericCertification
	}
	if !slices.Contains(certificationTypes, how.Type) {
		return malformed("call: not a certification type")
	}
	var hashed []packet.Subpacket
	if how.Local {
		hashed = append(hashed, subpacket(packet.SubExportable, true, 0))
	}
	if how.Irrevocable {
		hashed = append(hashed, subpacket(packet.SubRevocable, false, 0))
	}
	if how.TrustDepth != 0 || how.TrustAmount != 0 {
		hashed = append(hashed, subpacket(packet.SubTrust, false, how.TrustDepth, how.TrustAmount))
	}
	if how.Regex != "" {
		// RFC 9580 5.2.3.22: null-terminated.
		hashed = append(hashed, subpacket(packet.SubRegularExpression, true, append([]byte(how.Regex), 0)...))
	}
	lifetime, err := lifetimeOf(how.Lifetime)
	if err != nil {
		return err
	}
	if lifetime != 0 {
		hashed = append(hashed, subpacket(packet.SubExpirationTime, true, be32(lifetime)...))
	}
	return c.certify(other, userID, how.Type, opts, hashed)
}

// RevokeCertification revokes this certificate's certifications of another's
// user ID. When all of them that other holds are local, the revocation is
// marked as not to be exported too, so that it does not tell others what the
// certification would not have.
func (c *Certificate) RevokeCertification(other *Certificate, userID string, reason RevocationReason, opts *EditOptions) error {
	r, err := revocationReason(reason)
	if err != nil {
		return err
	}
	hashed := []packet.Subpacket{r}
	if other != nil && c.certifiedOnlyLocally(other, userID) {
		hashed = append(hashed, subpacket(packet.SubExportable, true, 0))
	}
	return c.certify(other, userID, packet.SigCertificationRevocation, opts, hashed)
}

// certifiedOnlyLocally reports whether the certifications this primary key put
// on the user ID of other are all marked as not to be exported, and there is
// one. Only those that check count; past the bound, it says no.
func (c *Certificate) certifiedOnlyLocally(other *Certificate, userID string) bool {
	u, err := other.userID(userID)
	if err != nil {
		return false
	}
	pub, err := publicKey(c.Primary.Public)
	if err != nil {
		return false
	}
	local, checks := false, 0
	for _, s := range u.Signatures {
		fps, ids := s.Issuers()
		if !slices.Contains(certificationTypes, s.Type) ||
			!slices.ContainsFunc(append(fps, ids...), func(id []byte) bool { return matches(c.Primary, id) }) {
			continue
		}
		if checks++; checks > maxMergeChecks {
			return false
		}
		if !valueHolds(pub, c.Primary.Public, other.Primary, s, nil, u) {
			continue
		}
		if exportable(s) {
			return false
		}
		local = true
	}
	return local
}

// certify puts a signature of this primary key on a user ID of other.
func (c *Certificate) certify(other *Certificate, userID string, typ packet.SignatureType, opts *EditOptions, hashed []packet.Subpacket) error {
	if other == nil {
		return malformed("call: no certificate to certify")
	}
	u, err := other.userID(userID)
	if err != nil {
		return err
	}
	e, err := c.edit(opts)
	if err != nil {
		return err
	}
	s, err := newSignature(c.Primary.Public, typ, e.key.id, e.o.Time, e.o.Rand, hashed...)
	if err != nil {
		return err
	}
	h, err := e.key.digest(s)
	if err != nil {
		return err
	}
	data, err := signedKey(other.Primary, s, nil, u)
	if err != nil {
		return err
	}
	h.Write(data)
	if err := trailer(h, s, nil); err != nil {
		return err
	}
	o := SignOptions{Policy: e.o.Policy, Time: e.o.Time, Rand: e.o.Rand}
	if err := e.key.sign(&o, s, h, h.Sum(nil)); err != nil {
		return err
	}
	list, err := components(other.packets)
	if err != nil {
		return err
	}
	at := (&editor{c: other, list: list}).userComponent(u)
	at.sigs = append(at.sigs, &packet.Framed{Packet: s})
	return other.replace(flatten(list))
}

// ChangePassphrase encrypts the secret keys under a new passphrase; nil
// removes the protection. opts.Passphrase gives the old ones.
func (c *Certificate) ChangePassphrase(passphrase []byte, opts *EditOptions) error {
	o := editDefaults(opts)
	u := newUnlocker(o.Passphrase, &budget{})
	list := slices.Clone(c.packets)
	changed := false
	for _, k := range c.Keys() {
		if k.Secret == nil {
			continue
		}
		// A stub stands for a key held elsewhere and stays as it is.
		if s := k.Secret.Protection.S2K; s != nil && s.Type == packet.S2KGNU &&
			!(k.Secret.Algorithm == packet.Kyber && isGnuPGComposite(s)) {
			continue
		}
		// Parsing the key shows that the passphrase was the right one.
		if _, err := u.private(k); err != nil {
			return err
		}
		fields, err := u.fields(k)
		if err != nil {
			return err
		}
		s := *k.Secret
		err = lockSecret(&s, fields, passphrase, o.Rand)
		clear(fields)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(list, func(f *packet.Framed) bool { return f.Packet == k.Secret })
		if i < 0 {
			return errNotOfCertificate
		}
		list[i], changed = &packet.Framed{Packet: &s}, true
	}
	if !changed {
		return errNoSecret
	}
	return c.replace(list)
}

// Merge adds what another copy of the same certificate holds: new user IDs,
// subkeys, signatures and secret data. Nothing added is trusted until it is
// judged.
//
// Self-signatures and revocations in the certificate's own name, of either
// copy, are kept only if their signature value checks under the primary key:
// anyone can append others to a copy, and enough of them would leave the
// certificate unusable for good. No policy is applied to this check. Signatures
// of others, designated revokers included, are kept as they are.
//
// Each copy has its own bound of 8192 such checks. Past it, those of c are
// kept unchecked, so that nothing it held is lost; a further Merge gets on to
// them.
//
// The revocations of other are checked first. When other needs more checks than
// the bound, Merge adds of it only its revocations: those in the certificate's
// name that checked, and those of others, each with the key or user ID it
// follows. Nothing else of other is added and nothing of c is changed, and
// Merge returns an error matching onecrypto.ErrLimit. More revocations than the
// bound, sound or not, can still keep a later one out.
//
// On that error c has changed all the same: keep and store it, or the
// revocations are lost.
func (c *Certificate) Merge(other *Certificate) error {
	if other == nil || !bytes.Equal(c.Primary.fingerprint, other.Primary.fingerprint) {
		return errs.New(errs.ErrWrongKey, "openpgp: not a copy of the same certificate")
	}
	mine, err := components(c.packets)
	if err != nil {
		return err
	}
	theirs, err := components(other.packets)
	if err != nil {
		return err
	}
	own, incoming := newSelfFilter(c), newSelfFilter(c)
	byID := map[string]*component{}
	for _, x := range mine {
		byID[x.id] = x
	}
	// What other would add, and to which component.
	type addition struct {
		to *component
		f  *packet.Framed
	}
	var list []addition
	var fresh []*component
	secrets := map[*component]*packet.Framed{} // heads that gain secret data
	have := map[*component]map[string]bool{}
	for _, y := range theirs {
		x := byID[y.id]
		if x == nil {
			x = &component{head: y.head, id: y.id}
			byID[y.id] = x
			fresh = append(fresh, x)
		} else if _, ok := x.head.Packet.(*packet.PublicKey); ok {
			if _, ok := y.head.Packet.(*packet.SecretKey); ok {
				secrets[x] = y.head
			}
		}
		if have[x] == nil {
			have[x] = map[string]bool{}
			for _, f := range x.sigs {
				b, err := f.Packet.AppendBody(nil)
				if err != nil {
					return err
				}
				have[x][string(b)] = true
			}
		}
		for _, f := range y.sigs {
			b, err := f.Packet.AppendBody(nil)
			if err != nil {
				return err
			}
			if !have[x][string(b)] {
				have[x][string(b)] = true
				list = append(list, addition{x, f})
			}
		}
	}
	// Revocations first, so that nothing else uses up the bound ahead of them.
	kept := make([]bool, len(list))
	for _, revocations := range []bool{true, false} {
		for i, a := range list {
			if isRevocation(a.f) == revocations {
				kept[i], _ = incoming.keeps(a.to, a.f)
			}
		}
	}
	if incoming.over {
		// Only the revocations, onto c as it was.
		for i, a := range list {
			kept[i] = kept[i] && isRevocation(a.f)
		}
		if !slices.Contains(kept, true) {
			return limited("merged self-signature count")
		}
	} else {
		for x, head := range secrets {
			x.head = head
		}
		for _, x := range mine {
			x.sigs = slices.DeleteFunc(x.sigs, func(f *packet.Framed) bool {
				ok, past := own.keeps(x, f)
				return !ok && !past
			})
		}
	}
	for i, a := range list {
		if kept[i] {
			a.to.sigs = append(a.to.sigs, a.f)
		}
	}
	for _, x := range fresh {
		if !incoming.over || len(x.sigs) > 0 {
			mine = addComponent(mine, x)
		}
	}
	if err := c.replace(flatten(mine)); err != nil {
		return err
	}
	if incoming.over {
		return limited("merged self-signature count")
	}
	return nil
}

func isRevocation(f *packet.Framed) bool {
	s, ok := f.Packet.(*packet.Signature)
	return ok && (s.Type == packet.SigKeyRevocation || s.Type == packet.SigSubkeyRevocation || s.Type == packet.SigCertificationRevocation)
}

// maxMergeChecks bounds the signatures verified of one copy in a Merge, and
// of one certificate by findJunk.
const maxMergeChecks = 8192

// selfFilter tells the self-signatures that check from those anyone could
// have appended.
type selfFilter struct {
	judge  judge
	pub    crypto.PublicKey // nil when the primary key cannot verify here
	checks int
	over   bool // a signature was left unchecked for the bound
}

func newSelfFilter(c *Certificate) *selfFilter {
	pub, err := publicKey(c.Primary.Public)
	if err != nil {
		pub = nil
	}
	return &selfFilter{judge: judge{cert: c}, pub: pub}
}

// keeps reports whether the signature packet f of the component x checks or
// needs no check. past means that the bound was reached before it could be
// checked, and sets over.
func (o *selfFilter) keeps(x *component, f *packet.Framed) (ok, past bool) {
	s, ok := f.Packet.(*packet.Signature)
	if !ok || o.pub == nil || !o.judge.selfSignature(s) {
		return true, false
	}
	var sub *Key
	var user *UserID
	key := func(k *packet.PublicKey) {
		if k.Subkey {
			sub = &Key{Public: k}
		}
	}
	switch p := x.head.Packet.(type) {
	case *packet.PublicKey:
		key(p)
	case *packet.SecretKey:
		key(&p.PublicKey)
	case *packet.UserID:
		user = &UserID{ID: string(p.ID)}
	case *packet.UserAttribute:
		user = &UserID{Attribute: p}
	default:
		return true, false
	}
	var judged bool
	switch {
	case user != nil:
		judged = s.Type == packet.SigCertificationRevocation || slices.Contains(certificationTypes, s.Type)
	case sub != nil:
		judged = s.Type == packet.SigSubkeyBinding || s.Type == packet.SigSubkeyRevocation
	default:
		judged = s.Type == packet.SigDirectKey || s.Type == packet.SigKeyRevocation
	}
	if !judged {
		return true, false
	}
	if o.checks >= maxMergeChecks {
		o.over = true
		return false, true
	}
	o.checks++
	return o.checksOut(s, sub, user), false
}

func (o *selfFilter) checksOut(s *packet.Signature, sub *Key, user *UserID) bool {
	return valueHolds(o.pub, o.judge.cert.Primary.Public, o.judge.cert.Primary, s, sub, user)
}

// valueHolds reports whether the value of s checks under the signer's key over
// the primary key and the subkey or user ID. No policy is applied.
func valueHolds(pub crypto.PublicKey, signer *packet.PublicKey, primary *Key, s *packet.Signature, sub *Key, user *UserID) bool {
	if !versionsMatch(signer.Version, s.Version) || s.Algorithm != signer.Algorithm {
		return false
	}
	info, ok := hashFor(s.Hash)
	h, err := newDigest(s)
	if !ok || err != nil {
		return false
	}
	data, err := signedKey(primary, s, sub, user)
	if err != nil {
		return false
	}
	h.Write(data)
	if trailer(h, s, nil) != nil {
		return false
	}
	digest := h.Sum(nil)
	return digest[0] == s.HashPrefix[0] && digest[1] == s.HashPrefix[1] &&
		signatureHolds(pub, signer, s, info, digest) == nil
}

// Armored returns the certificate that may be given to others as a public key
// block in ASCII armor: what [Certificate.WriteTo] writes, which holds no
// secret key data. [Certificate.ArmoredSecret] writes the secret key.
func (c *Certificate) Armored() ([]byte, error) {
	return c.armor(packet.ArmorPublicKey, false)
}

// ArmoredSecret returns all that the certificate holds in ASCII armor, as a
// private key block when it holds secret key data: see
// [Certificate.WriteSecretTo]. Secret keys without a passphrase are written
// unprotected.
func (c *Certificate) ArmoredSecret() ([]byte, error) {
	if c.HasSecret() {
		return c.armor(packet.ArmorPrivateKey, true)
	}
	return c.armor(packet.ArmorPublicKey, true)
}

func (c *Certificate) armor(kind string, all bool) ([]byte, error) {
	var b bytes.Buffer
	err := armored(&b, true, kind, c.Primary.Public.Version < 6, func(w io.Writer) error {
		_, err := c.writeTo(w, all, all)
		return err
	})
	return b.Bytes(), err
}
