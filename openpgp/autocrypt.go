package openpgp

// Autocrypt Level 1, revision 1.1: the mail header, what is remembered about a
// correspondent, the recommendation and the setup message.

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"io"
	"slices"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

// maxAutocryptHeader is the most a header field may be (Autocrypt 1.1, header
// injection).
const maxAutocryptHeader = 10 << 10

// AutocryptKey returns the minimal certificate for an Autocrypt header of the
// address: the primary key, one user ID and one encryption subkey, without
// secret data. The user ID is one of the address if there is one, and the
// primary user ID otherwise. Zero at means now.
func (c *Certificate) AutocryptKey(address string, at time.Time) (*Certificate, error) {
	if at.IsZero() {
		at = time.Now()
	}
	public, err := c.WithoutSecrets()
	if err != nil {
		return nil, err
	}
	e := &editor{c: public, o: editDefaults(&EditOptions{Time: at})}
	var user *UserID
	for _, u := range public.UserIDs {
		if u.Attribute == nil && equalFoldASCII(u.Email(), address) && !e.revoked(u) {
			user = u
			break
		}
	}
	if user == nil {
		if user, _ = e.primaryUser(); user == nil {
			return nil, errs.New(errs.ErrPolicy, "openpgp: the certificate has no user ID in force")
		}
	}
	var sub *Key
	for _, k := range public.EncryptionKeys(at, nil) {
		if k != public.Primary && (sub == nil || k.Public.Created >= sub.Public.Created) {
			sub = k
		}
	}
	if sub == nil {
		return nil, errNoEncryptionKey
	}
	self, binding := e.current(nil, user), e.current(sub, nil)
	direct := e.current(nil, nil)
	list, err := components(public.packets)
	if err != nil {
		return nil, err
	}
	e.list = list
	primary, uid, subkey := e.componentOf(public.Primary), e.userComponent(user), e.componentOf(sub)
	primary.sigs = nil
	if public.Primary.Public.Version >= 6 && direct != nil {
		primary.sigs = []*packet.Framed{{Packet: direct}}
	}
	uid.sigs = []*packet.Framed{{Packet: self}}
	subkey.sigs = []*packet.Framed{{Packet: binding}}
	return certificateOf(flatten([]*component{primary, uid, subkey}))
}

// AutocryptHeader is the content of an Autocrypt or Autocrypt-Gossip header
// field.
type AutocryptHeader struct {
	// Address is the mail address the key is for.
	Address     string
	Certificate *Certificate
	// PreferEncrypt is prefer-encrypt=mutual, which gossip does not state.
	PreferEncrypt bool
	// Gossip makes it an Autocrypt-Gossip field.
	Gossip bool
}

// Format returns the whole header field, folded, with the minimal form of the
// certificate (see [Certificate.AutocryptKey]). Zero at means now.
func (h AutocryptHeader) Format(at time.Time) (string, error) {
	if _, _, err := splitAddress(h.Address); err != nil || strings.ContainsAny(h.Address, "; \t") {
		return "", malformed("mail address")
	}
	if h.Certificate == nil {
		return "", malformed("Autocrypt header: no certificate")
	}
	c, err := h.Certificate.AutocryptKey(h.Address, at)
	if err != nil {
		return "", err
	}
	var key bytes.Buffer
	if _, err := c.WriteTo(&key); err != nil {
		return "", err
	}
	name := "Autocrypt: "
	if h.Gossip {
		name = "Autocrypt-Gossip: "
	}
	var b strings.Builder
	b.WriteString(name + "addr=" + h.Address + ";")
	if h.PreferEncrypt && !h.Gossip {
		b.WriteString(" prefer-encrypt=mutual;")
	}
	b.WriteString(" keydata=")
	for data := base64.StdEncoding.EncodeToString(key.Bytes()); data != ""; {
		n := min(len(data), 76)
		b.WriteString("\r\n " + data[:n])
		data = data[n:]
	}
	if b.Len() > maxAutocryptHeader {
		return "", limited("Autocrypt header size")
	}
	b.WriteString("\r\n")
	return b.String(), nil
}

// ParseAutocryptHeader reads the value of an Autocrypt or Autocrypt-Gossip
// mail header, folded or not. The certificate has not been judged.
func ParseAutocryptHeader(value string) (address string, cert *Certificate, preferEncrypt bool, err error) {
	bad := func(what string) (string, *Certificate, bool, error) {
		return "", nil, false, malformed("Autocrypt header: " + what)
	}
	if len(value) > maxAutocryptHeader {
		return "", nil, false, limited("Autocrypt header size")
	}
	seen := map[string]string{}
	for _, part := range strings.Split(value, ";") {
		if strings.TrimSpace(part) == "" {
			continue
		}
		name, v, ok := strings.Cut(part, "=")
		name = strings.TrimSpace(name)
		if _, again := seen[name]; !ok || name == "" || again {
			return bad("attributes")
		}
		switch {
		case name == "addr", name == "keydata", name == "prefer-encrypt", name[0] == '_':
		default:
			return bad("an unknown critical attribute")
		}
		seen[name] = strings.TrimSpace(v)
	}
	address = seen["addr"]
	if _, _, err := splitAddress(address); err != nil {
		return bad("addr")
	}
	data, err := base64.StdEncoding.DecodeString(strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, seen["keydata"]))
	if err != nil || len(data) == 0 {
		return bad("keydata")
	}
	ring, err := certificates(data, policy.Limits{}.WithDefaults())
	if err != nil {
		return "", nil, false, err
	}
	if len(ring) != 1 || ring[0].HasSecret() {
		return bad("keydata is not one public key")
	}
	return address, ring[0], seen["prefer-encrypt"] == "mutual", nil
}

// AutocryptPeer is what is remembered about one correspondent. The zero value
// is a correspondent nothing is known about. The fields may be stored and
// restored.
type AutocryptPeer struct {
	// LastSeen is the time of the newest message from the peer.
	LastSeen time.Time
	// Timestamp is the time of the newest message with a header.
	Timestamp     time.Time
	PublicKey     *Certificate
	PreferEncrypt bool
	// GossipTimestamp and GossipKey are what others said.
	GossipTimestamp time.Time
	GossipKey       *Certificate
}

// AutocryptMessage is what of a received message the peer state depends on.
type AutocryptMessage struct {
	// From lists the addresses of the From field.
	From []string
	// Date is the Date field, zero when there is none. Received is when the
	// message arrived.
	Date, Received time.Time
	// Headers are the values of its Autocrypt fields.
	Headers []string
	// Report is a multipart/report message. Spam is one held to be spam.
	Report, Spam bool
}

// effectiveDate is the date of a message, which cannot lie after its arrival.
func effectiveDate(date, received time.Time) time.Time {
	if date.IsZero() || date.After(received) {
		return received
	}
	return date
}

// Update applies a message from the peer with the address (Autocrypt 1.1,
// updating state). Messages that are reports or spam, or not from that one
// address alone, change nothing.
func (p *AutocryptPeer) Update(address string, m AutocryptMessage) {
	if m.Report || m.Spam || len(m.From) != 1 || !strings.EqualFold(m.From[0], address) {
		return
	}
	date := effectiveDate(m.Date, m.Received)
	if !p.Timestamp.IsZero() && date.Before(p.Timestamp) {
		return
	}
	if date.After(p.LastSeen) {
		p.LastSeen = date
	}
	var key *Certificate
	var prefer bool
	valid := 0
	// A message with more than this is as one with two.
	for _, h := range m.Headers[:min(len(m.Headers), 8)] {
		a, c, mutual, err := ParseAutocryptHeader(h)
		if err == nil && strings.EqualFold(a, address) {
			key, prefer, valid = c, mutual, valid+1
		}
	}
	if valid == 1 && len(m.Headers) <= 8 {
		p.Timestamp, p.PublicKey, p.PreferEncrypt = date, key, prefer
	}
}

// Gossip applies the value of an Autocrypt-Gossip field found inside a
// decrypted message. recipients are the addresses of the message's To, Cc and
// Reply-To fields: gossip about anyone else is ignored.
func (p *AutocryptPeer) Gossip(address, value string, recipients []string, date, received time.Time) {
	a, c, _, err := ParseAutocryptHeader(value)
	if err != nil || !strings.EqualFold(a, address) ||
		!slices.ContainsFunc(recipients, func(r string) bool { return strings.EqualFold(r, a) }) {
		return
	}
	if d := effectiveDate(date, received); p.GossipTimestamp.IsZero() || !d.Before(p.GossipTimestamp) {
		p.GossipTimestamp, p.GossipKey = d, c
	}
}

// Recommendation is what Autocrypt advises about encrypting a message.
type Recommendation uint8

// The recommendations, from no to yes.
const (
	// RecommendDisable means encryption is not possible.
	RecommendDisable Recommendation = iota
	// RecommendDiscourage means it is possible but may well not be readable.
	RecommendDiscourage
	// RecommendAvailable means it can be offered.
	RecommendAvailable
	// RecommendEncrypt means it should be the default.
	RecommendEncrypt
)

// String returns the name the specification uses.
func (r Recommendation) String() string {
	switch r {
	case RecommendDiscourage:
		return "discourage"
	case RecommendAvailable:
		return "available"
	case RecommendEncrypt:
		return "encrypt"
	}
	return "disable"
}

// AutocryptOptions describes the message being written.
type AutocryptOptions struct {
	// PreferEncrypt is the sender's own prefer-encrypt=mutual.
	PreferEncrypt bool
	// ReplyToEncrypted is a reply to an encrypted message.
	ReplyToEncrypted bool
	// Time is the present. Zero means now.
	Time   time.Time
	Policy *policy.Policy
}

// autocryptStale is how long after the last header the peer may have stopped
// using Autocrypt.
const autocryptStale = 35 * 24 * time.Hour

// Recommend advises about a message to this one peer, and returns the
// certificate to encrypt to unless the answer is RecommendDisable.
func (p *AutocryptPeer) Recommend(opts *AutocryptOptions) (Recommendation, *Certificate) {
	var o AutocryptOptions
	if opts != nil {
		o = *opts
	}
	usable := func(c *Certificate) bool { return c != nil && len(c.EncryptionKeys(o.Time, o.Policy)) > 0 }
	r, key := RecommendAvailable, p.PublicKey
	switch {
	case usable(p.PublicKey):
		if p.LastSeen.Sub(p.Timestamp) > autocryptStale {
			r = RecommendDiscourage
		}
	case usable(p.GossipKey):
		r, key = RecommendDiscourage, p.GossipKey
	default:
		return RecommendDisable, nil
	}
	if o.ReplyToEncrypted || r == RecommendAvailable && p.PreferEncrypt && o.PreferEncrypt {
		r = RecommendEncrypt
	}
	return r, key
}

// CombineRecommendations is the advice for a message to several peers: no
// peer may rule it out, and it is encrypted by default only if all say so.
func CombineRecommendations(each ...Recommendation) Recommendation {
	switch {
	case len(each) == 0 || slices.Contains(each, RecommendDisable):
		return RecommendDisable
	case !slices.ContainsFunc(each, func(r Recommendation) bool { return r != RecommendEncrypt }):
		return RecommendEncrypt
	case slices.Contains(each, RecommendDiscourage):
		return RecommendDiscourage
	}
	return RecommendAvailable
}

const autocryptPreference = "Autocrypt-Prefer-Encrypt"

// SetupOptions configures an Autocrypt Setup Message.
type SetupOptions struct {
	// Code is the setup code, nine groups of four digits. Empty means a new
	// random one.
	Code string
	// PreferEncrypt is the account's prefer-encrypt=mutual.
	PreferEncrypt bool
	// Passphrase unlocks a protected key, which goes into the message
	// protected by the setup code alone.
	Passphrase PassphraseFunc
	// Rand replaces crypto/rand, for tests only.
	Rand io.Reader
}

// setupCode normalizes what the user typed: 36 digits, however separated.
func setupCode(s string) (string, bool) {
	var digits []byte
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
			digits = append(digits, byte(r))
		case r != '-' && r != ' ' && r != '\t' && r != '\r' && r != '\n':
			return "", false
		}
		if len(digits) > 36 {
			return "", false
		}
	}
	if len(digits) != 36 {
		return "", false
	}
	var b strings.Builder
	for i := 0; i < 36; i += 4 {
		if i > 0 {
			b.WriteByte('-')
		}
		b.Write(digits[i : i+4])
	}
	return b.String(), true
}

func newSetupCode(random io.Reader) (string, error) {
	var digits []byte
	var b [1]byte
	for len(digits) < 36 {
		if _, err := io.ReadFull(random, b[:]); err != nil {
			return "", err
		}
		// Rejection keeps the digits equally likely.
		if b[0] < 250 {
			digits = append(digits, '0'+b[0]%10)
		}
	}
	code, _ := setupCode(string(digits))
	return code, nil
}

// NewSetupMessage makes the armored message that carries a secret key to
// another mail client, and the setup code that opens it. The code is as secret
// as the key: show it to the user and do not send it.
func (c *Certificate) NewSetupMessage(opts *SetupOptions) (message []byte, code string, err error) {
	var o SetupOptions
	if opts != nil {
		o = *opts
	}
	if o.Rand == nil {
		o.Rand = rand.Reader
	}
	if !c.HasSecret() {
		return nil, "", errNoSecret
	}
	if o.Code == "" {
		if code, err = newSetupCode(o.Rand); err != nil {
			return nil, "", err
		}
	} else {
		var ok bool
		if code, ok = setupCode(o.Code); !ok {
			return nil, "", malformed("setup code: not 36 digits")
		}
	}
	key, err := certificateOf(c.packets)
	if err != nil {
		return nil, "", err
	}
	if slices.ContainsFunc(key.Keys(), locked) {
		if err := key.ChangePassphrase(nil, &EditOptions{Passphrase: o.Passphrase, Rand: o.Rand}); err != nil {
			return nil, "", err
		}
	}
	var raw, inner, data, out bytes.Buffer
	if _, err := key.WriteSecretTo(&raw); err != nil {
		return nil, "", err
	}
	preference := "nopreference"
	if o.PreferEncrypt {
		preference = "mutual"
	}
	armor := func(dst io.Writer, kind string, header packet.ArmorHeader, content []byte, extra ...packet.ArmorHeader) error {
		w, err := packet.NewArmorWriter(dst, kind, &packet.ArmorWriterOptions{
			Headers: append([]packet.ArmorHeader{header}, extra...), Checksum: true,
		})
		if err != nil {
			return err
		}
		if _, err := w.Write(content); err != nil {
			return err
		}
		return w.Close()
	}
	if err := armor(&inner, packet.ArmorPrivateKey, packet.ArmorHeader{Key: autocryptPreference, Value: preference}, raw.Bytes()); err != nil {
		return nil, "", err
	}
	err = Encrypt(&data, &inner, nil, &EncryptOptions{
		Passwords: [][]byte{[]byte(code)}, Format: FormatSEIPD1, Cipher: packet.AES256, Rand: o.Rand,
	})
	if err != nil {
		return nil, "", err
	}
	err = armor(&out, packet.ArmorMessage, packet.ArmorHeader{Key: "Passphrase-Format", Value: "numeric9x4"}, data.Bytes(),
		packet.ArmorHeader{Key: "Passphrase-Begin", Value: code[:2]})
	return out.Bytes(), code, err
}

// armoredBlock returns the first block of the kind in text.
func armoredBlock(data []byte, kind string) (*packet.Armor, error) {
	i := bytes.Index(data, []byte("-----BEGIN "+kind+"-----"))
	end := []byte("-----END " + kind + "-----")
	if i < 0 {
		return nil, malformed("setup message: no " + kind)
	}
	n := bytes.Index(data[i:], end)
	if n < 0 {
		return nil, malformed("setup message: truncated " + kind)
	}
	return packet.DecodeArmor(data[i:i+n+len(end)], nil)
}

// maxSetupMessage bounds a setup message.
const maxSetupMessage = 4 << 20

// OpenSetupMessage takes the secret key out of an Autocrypt Setup Message,
// with the setup code the user typed. Text around the armored block is
// ignored. A wrong code and an altered message give the same error.
func OpenSetupMessage(message []byte, code string) (cert *Certificate, preferEncrypt bool, err error) {
	if len(message) > maxSetupMessage {
		return nil, false, limited("setup message size")
	}
	code, ok := setupCode(code)
	if !ok {
		return nil, false, errs.New(errs.ErrPassphrase, "openpgp: a setup code is 36 digits")
	}
	outer, err := armoredBlock(message, packet.ArmorMessage)
	if err != nil {
		return nil, false, err
	}
	p := policy.Standard()
	p.Limits.MaxDecompressedSize = maxSetupMessage
	clear, _, err := DecryptBytes(outer.Data, nil, &DecryptOptions{Passwords: [][]byte{[]byte(code)}, Policy: p})
	if err != nil {
		return nil, false, err
	}
	inner, err := armoredBlock(clear, packet.ArmorPrivateKey)
	if err != nil {
		return nil, false, err
	}
	ring, err := certificates(inner.Data, policy.Limits{}.WithDefaults())
	if err != nil {
		return nil, false, err
	}
	if len(ring) != 1 || !ring[0].HasSecret() {
		return nil, false, malformed("setup message: not one secret key")
	}
	for _, h := range inner.Headers {
		if h.Key == autocryptPreference {
			preferEncrypt = h.Value == "mutual"
		}
	}
	return ring[0], preferEncrypt, nil
}
