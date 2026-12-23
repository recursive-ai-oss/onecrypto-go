package sshkey

import (
	"crypto/rsa"
	"strings"
	"unicode/utf8"

	"recursiveai.org/go/onecrypto/internal/errs"
)

// The names of the critical options and extensions that PROTOCOL.certkeys
// defines.
const (
	OptionForceCommand         = "force-command"
	OptionSourceAddress        = "source-address"
	OptionVerifyRequired       = "verify-required"
	ExtensionNoTouchRequired   = "no-touch-required"
	ExtensionPermitX11         = "permit-X11-forwarding"
	ExtensionPermitAgent       = "permit-agent-forwarding"
	ExtensionPermitPortForward = "permit-port-forwarding"
	ExtensionPermitPTY         = "permit-pty"
	ExtensionPermitUserRC      = "permit-user-rc"
	maxStrictPrincipals        = 256
)

var errStrict = errs.New(errs.ErrFormat, "sshkey: the certificate breaks the rules for one that is relied on")

// ParseStrictCertificate is [ParseCertificate] for a certificate that is about
// to be relied on. It also refuses more than 256 principals (the most
// ssh-keygen issues), a key id that holds a NUL, a principal or option name
// that is not UTF-8 or holds a NUL, such a force-command or source-address
// value, and an RSA key under 1024 bits. Both parsers refuse repeated and
// unordered options and RSA keys over 16384 bits. ParseCertificate applies
// these rules too to a certificate that a security key signed through WebAuthn.
//
// A key id is free text in any encoding: do not take it to be UTF-8.
//
// It does not check the signature, the validity, the principals, what the
// critical options say, or whether the authority is trusted.
func ParseStrictCertificate(blob []byte) (*Certificate, error) {
	c, err := parseCertificate(blob, parseOptions{})
	if err != nil {
		return nil, err
	}
	if err := c.checkStrict(); err != nil {
		return nil, err
	}
	return c, nil
}

// ParseDSACertificate is [ParseStrictCertificate] that also reads "ssh-dss"
// certified keys and authorities, for old equipment. To verify a signature of
// a DSA authority, name "ssh-dss" to [Certificate.VerifySignatureUnder].
func ParseDSACertificate(blob []byte) (*Certificate, error) {
	c, err := parseCertificate(blob, parseOptions{dsa: true})
	if err != nil {
		return nil, err
	}
	if err := c.checkStrict(); err != nil {
		return nil, err
	}
	return c, nil
}

func parseSigner(blob []byte, o parseOptions) (*PublicKey, error) {
	if o.dsa {
		return parseAnyPublicKey(blob)
	}
	return ParsePublicKey(blob)
}

// validName says whether s is text that every reader sees alike.
func validName(s string) bool {
	return utf8.ValidString(s) && strings.IndexByte(s, 0) < 0
}

func (c *Certificate) checkStrict() error {
	if len(c.Principals) > maxStrictPrincipals {
		return errs.New(errs.ErrLimit, "sshkey: certificate with too many principals")
	}
	if strings.IndexByte(c.KeyID, 0) >= 0 {
		return errStrict
	}
	for _, p := range c.Principals {
		if !validName(p) {
			return errStrict
		}
	}
	for i, list := range [][]Option{c.CriticalOptions, c.Extensions} {
		for j, o := range list {
			if !validName(o.Name) || j > 0 && o.Name <= list[j-1].Name {
				return errStrict
			}
			if i == 0 && (o.Name == OptionForceCommand || o.Name == OptionSourceAddress) {
				if _, ok := o.Text(); !ok {
					return errStrict
				}
			}
		}
	}
	for _, k := range []*PublicKey{c.Key, c.SignatureKey} {
		if k == nil {
			continue
		}
		if pub, ok := k.key.(*rsa.PublicKey); ok && pub.N.BitLen() < minRSABits {
			return unsupported("RSA key size")
		}
	}
	return nil
}

// Text returns the value of an option whose data is one string of text, as that
// of force-command and source-address is. It reports false if the data is
// something else, or the text is not UTF-8 or holds a NUL.
func (o Option) Text() (string, bool) {
	r := NewReader(o.Data)
	s, err := r.text()
	if err != nil || r.Len() != 0 || !validName(s) {
		return "", false
	}
	return s, true
}
