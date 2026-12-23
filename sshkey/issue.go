package sshkey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"math"
	"math/big"
	"net/netip"
	"slices"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/msgsign"
	"recursiveai.org/go/onecrypto/internal/stdpolicy"
	"recursiveai.org/go/onecrypto/policy"
)

// CertificateTemplate is what an authority says in a certificate. Nothing is
// permitted unless it is asked for, and the two widest grants, every principal
// and no expiry, have to be named.
type CertificateTemplate struct {
	// CertType is UserCertificate or HostCertificate.
	CertType uint32
	// Serial numbers the certificate, for revocation. Zero means unnumbered: it
	// cannot be revoked by number.
	Serial uint64
	// KeyID names the certificate in logs and in revocation lists. It is free
	// text and may not hold a NUL.
	KeyID string
	// Principals are the user or host names the certificate is for, at most
	// 256.
	Principals []string
	// AnyPrincipal must be set, and Principals empty, for a certificate that is
	// valid for every name.
	AnyPrincipal bool
	// ValidAfter and ValidBefore bound the validity, to the second. A zero
	// ValidAfter means no beginning. A zero ValidBefore needs NeverExpires.
	ValidAfter, ValidBefore time.Time
	// NeverExpires must be set, and ValidBefore zero, for a certificate without
	// an end.
	NeverExpires bool
	// CriticalOptions and Extensions are written in the order the format asks
	// for. A name may be given once. See [ForceCommandOption],
	// [SourceAddressOption] and [StandardUserExtensions].
	CriticalOptions, Extensions []Option
	// RSAHash is the hash of the signature of an RSA authority: crypto.SHA512,
	// the default, or crypto.SHA256.
	RSAHash crypto.Hash
	// Policy judges the key of the authority. Nil means policy.Standard.
	Policy *policy.Policy
}

// ForceCommandOption returns the critical option that replaces whatever
// command a user asks for. The command may not be empty, hold a NUL or be
// other than UTF-8.
func ForceCommandOption(command string) (Option, error) {
	if command == "" || !validName(command) {
		return Option{}, malformed("force-command")
	}
	return Option{OptionForceCommand, AppendString(nil, command)}, nil
}

// SourceAddressOption returns the critical option that restricts where a
// certificate may be used from. Each entry is an address or a CIDR range such
// as "192.0.2.0/24", with no address bits set beyond the prefix. As
// "ssh-keygen -s", it refuses address patterns with * and ?.
func SourceAddressOption(entries ...string) (Option, error) {
	if len(entries) == 0 {
		return Option{}, malformed("source-address")
	}
	for _, e := range entries {
		if strings.Contains(e, "/") {
			if p, err := netip.ParsePrefix(e); err != nil || p != p.Masked() {
				return Option{}, malformed("source-address")
			}
		} else if a, err := netip.ParseAddr(e); err != nil || a.Zone() != "" {
			return Option{}, malformed("source-address")
		}
	}
	return Option{OptionSourceAddress, AppendString(nil, strings.Join(entries, ","))}, nil
}

// StandardUserExtensions returns the extensions ssh-keygen gives a user
// certificate by default: X11, agent and port forwarding, a terminal and the
// user's start-up file.
func StandardUserExtensions() []Option {
	return []Option{
		{Name: ExtensionPermitX11},
		{Name: ExtensionPermitAgent},
		{Name: ExtensionPermitPortForward},
		{Name: ExtensionPermitPTY},
		{Name: ExtensionPermitUserRC},
	}
}

func optionList(options []Option) ([]byte, error) {
	sorted := slices.Clone(options)
	slices.SortFunc(sorted, func(a, b Option) int { return strings.Compare(a.Name, b.Name) })
	var out []byte
	for i, o := range sorted {
		if o.Name == "" || !validName(o.Name) || i > 0 && o.Name == sorted[i-1].Name {
			return nil, malformed("certificate options: an empty, unreadable or repeated name")
		}
		if len(o.Data) > maxCertSize || len(out) > maxCertSize {
			return nil, errs.New(errs.ErrLimit, "sshkey: certificate options too large")
		}
		out = AppendString(AppendString(out, o.Name), o.Data)
	}
	return out, nil
}

func unixSeconds(t time.Time) (uint64, error) {
	if t.Unix() < 0 {
		return 0, malformed("certificate validity: a time before 1970")
	}
	return uint64(t.Unix()), nil
}

// IssueCertificate certifies key with the authority ca, an Ed25519, ECDSA or
// RSA key in memory or behind any crypto.Signer. A signer with a SignMessage
// method, as an RSA or ECDSA key in an ssh-agent has, is given the message.
// The signature is verified before the certificate is returned, so a faulty
// signer is caught.
//
// The certified key may be of any type [ParsePublicKey] reads. A certificate
// that [ParseStrictCertificate] would refuse is not issued.
func IssueCertificate(key *PublicKey, ca crypto.Signer, t *CertificateTemplate) (*Certificate, error) {
	if key == nil || key.key == nil || t == nil {
		return nil, errs.New(errs.ErrFormat, "sshkey: no key or no template")
	}
	if ca == nil {
		return nil, errs.New(errs.ErrWrongKey, "sshkey: no authority")
	}
	// The blob, not the exported fields, is what gets certified.
	key, err := ParsePublicKey(key.Blob)
	if err != nil {
		return nil, err
	}
	if t.CertType != UserCertificate && t.CertType != HostCertificate {
		return nil, malformed("certificate type")
	}
	if (len(t.Principals) == 0) != t.AnyPrincipal {
		return nil, errs.New(errs.ErrPolicy, "sshkey: give principals, or set AnyPrincipal and give none")
	}
	if t.ValidBefore.IsZero() != t.NeverExpires {
		return nil, errs.New(errs.ErrPolicy, "sshkey: give ValidBefore, or set NeverExpires and give none")
	}
	if len(t.Principals) > maxStrictPrincipals {
		return nil, errs.New(errs.ErrLimit, "sshkey: certificate with too many principals")
	}
	var after uint64
	before := uint64(math.MaxUint64)
	if !t.ValidAfter.IsZero() {
		if after, err = unixSeconds(t.ValidAfter); err != nil {
			return nil, err
		}
	}
	if !t.NeverExpires {
		if before, err = unixSeconds(t.ValidBefore); err != nil {
			return nil, err
		}
	}
	if before <= after {
		return nil, malformed("certificate validity: an empty period")
	}
	if strings.IndexByte(t.KeyID, 0) >= 0 || len(t.KeyID) > maxCertSize {
		return nil, malformed("certificate key id")
	}
	var principals []byte
	for _, p := range t.Principals {
		if p == "" || !validName(p) || len(p) > maxCertSize {
			return nil, malformed("certificate principal")
		}
		principals = AppendString(principals, p)
	}
	critical, err := optionList(t.CriticalOptions)
	if err != nil {
		return nil, err
	}
	extensions, err := optionList(t.Extensions)
	if err != nil {
		return nil, err
	}

	public := ca.Public()
	authority, err := NewPublicKey(public)
	if err != nil {
		return nil, err
	}
	p := t.Policy
	if p == nil {
		p = stdpolicy.Get()
	}
	if err := p.CheckKey(public, policy.UseSign, time.Now()).Err(); err != nil {
		return nil, err
	}

	// sk-ssh-ed25519@openssh.com becomes sk-ssh-ed25519-cert-v01@openssh.com.
	typ := strings.TrimSuffix(key.Type, "@openssh.com") + certSuffix
	nonce := make([]byte, 32)
	rand.Read(nonce)
	blob := AppendString(AppendString(nil, typ), nonce)
	r := NewReader(key.Blob)
	r.Bytes() // the type
	blob = append(blob, r.b...)
	blob = binary.BigEndian.AppendUint64(blob, t.Serial)
	blob = binary.BigEndian.AppendUint32(blob, t.CertType)
	blob = AppendString(AppendString(blob, t.KeyID), principals)
	blob = binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(blob, after), before)
	blob = AppendString(AppendString(blob, critical), extensions)
	blob = AppendString(AppendString(blob, ""), authority.Blob)
	if len(blob) > maxCertSize {
		return nil, errs.New(errs.ErrLimit, "sshkey: certificate too large")
	}

	algorithm := authority.Type
	var opts crypto.SignerOpts = crypto.Hash(0)
	input := blob
	switch k := public.(type) {
	case ed25519.PublicKey:
	case *rsa.PublicKey:
		switch t.RSAHash {
		case 0, crypto.SHA512:
			d := sha512.Sum512(blob)
			algorithm, opts, input = SignatureRSASHA512, crypto.SHA512, d[:]
		case crypto.SHA256:
			d := sha256.Sum256(blob)
			algorithm, opts, input = SignatureRSASHA256, crypto.SHA256, d[:]
		default:
			return nil, unsupported("RSA signature hash")
		}
	case *ecdsa.PublicKey:
		switch bits := k.Curve.Params().BitSize; {
		case bits <= 256:
			d := sha256.Sum256(blob)
			opts, input = crypto.SHA256, d[:]
		case bits <= 384:
			d := sha512.Sum384(blob)
			opts, input = crypto.SHA384, d[:]
		default:
			d := sha512.Sum512(blob)
			opts, input = crypto.SHA512, d[:]
		}
	default:
		return nil, unsupported("authority key type")
	}
	value, err := msgsign.Sign(ca, rand.Reader, blob, input, opts)
	if err != nil {
		return nil, err
	}
	if _, ok := public.(*ecdsa.PublicKey); ok {
		var sig struct{ R, S *big.Int }
		if rest, e := asn1.Unmarshal(value, &sig); e != nil || len(rest) != 0 || sig.R.Sign() <= 0 || sig.S.Sign() <= 0 {
			return nil, malformed("ECDSA signature from the signer")
		}
		value = AppendMpint(AppendMpint(nil, sig.R.Bytes()), sig.S.Bytes())
	}
	blob = AppendString(blob, AppendString(AppendString(nil, algorithm), value))
	c, err := ParseStrictCertificate(blob)
	if err != nil {
		return nil, err
	}
	// A faulty or hostile token or agent must not pass off anything else.
	if _, err := c.VerifySignatureUnder([]string{algorithm}, p, time.Time{}); err != nil {
		return nil, errs.Wrap(errs.ErrTampered, "sshkey: the signature from the authority does not verify", err)
	}
	return c, nil
}

// MarshalAuthorizedKey returns the certificate as the line of a -cert.pub file,
// with its comment and a final newline. Line breaks in the comment are written
// as spaces.
func (c *Certificate) MarshalAuthorizedKey() []byte {
	b := append([]byte(c.Type), ' ')
	b = base64.StdEncoding.AppendEncode(b, c.Blob)
	if c.Comment != "" {
		b = append(append(b, ' '), oneLine(c.Comment)...)
	}
	return append(b, '\n')
}
