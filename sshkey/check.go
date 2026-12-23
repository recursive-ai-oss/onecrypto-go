package sshkey

import (
	"bytes"
	"crypto"
	//lint:ignore SA1019 legacy DSA keys are read, never made
	"crypto/dsa"
	"net/netip"
	"slices"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/sshglob"
	"recursiveai.org/go/onecrypto/internal/stdpolicy"
	"recursiveai.org/go/onecrypto/policy"
)

// Bounds the name a certificate is checked for, and with it the work of
// matching the patterns of a host certificate.
const maxCheckedName = 1024

// CheckOptions says what [Certificate.Check] holds a certificate to. Nothing is
// trusted or permitted unless it is given here: the zero value refuses every
// certificate.
type CheckOptions struct {
	// Authorities are the keys trusted to sign certificates of this CertType,
	// for this Principal. A certificate signed by any other key is refused.
	//
	// The Options of a key, as read from an authorized_keys line, restrict what
	// it may be trusted for, and Check does not apply them: a key that has
	// options other than a bare "cert-authority" is refused. Apply them
	// yourself and clear the field.
	Authorities []*PublicKey
	// CertType is the kind of certificate wanted: UserCertificate when a client
	// logs in, HostCertificate when a server proves who it is.
	CertType uint32
	// Principal is the name the certificate is used under: the account asked
	// for, or the host name connected to. It is required.
	//
	// The principals of a user certificate are compared byte for byte. Those of
	// a host certificate may hold the wildcards * and ?, as in OpenSSH 10.3 and
	// later. Case counts: ssh puts host names in lower case before it compares
	// them, and so should the caller.
	Principal string
	// AllowNoPrincipals accepts a certificate that names no principal at all.
	// The format gives such a certificate to EVERY name (PROTOCOL.certkeys);
	// OpenSSH 10.3 and later give it to none, and so does Check unless this is
	// set.
	AllowNoPrincipals bool
	// Time is when the certificate must be valid and its algorithms acceptable.
	// Zero means now.
	Time time.Time
	// ClientAddress is the address the client connects from, without its port.
	// A certificate with source-address is refused when it is not given. An
	// IPv4 address mapped into IPv6 counts as the IPv4 address.
	ClientAddress netip.Addr
	// EnforcedOptions names the critical options, other than source-address,
	// that the caller enforces itself, such as [OptionForceCommand] and
	// [OptionVerifyRequired]. A certificate with a critical option that is not
	// named here is refused. source-address is always enforced by Check, and
	// naming it changes nothing. Host certificates have no force-command or
	// verify-required: one that carries either is refused.
	EnforcedOptions []string
	// Revoked is the revocation list. It is consulted for the serial number and
	// key id, the certified key and the key of the authority. Nil means that
	// revocation is NOT checked, which [CheckResult.RevocationChecked] reports:
	// a caller whose list could not be read must not pass nil instead.
	Revoked *RevocationList
	// Algorithms are those accepted for the signature of the authority. Nil
	// means [SignatureAlgorithms] without [SignatureWebAuthn]: an authority
	// that signs through a browser is accepted only when that algorithm is
	// named, as by sshd up to OpenSSH 10.2; later releases accept it unasked.
	// SHA-1 is in neither. An empty list accepts none.
	Algorithms []string
	// Policy judges the certified key and the key of the authority. Nil means
	// policy.Standard.
	Policy *policy.Policy
}

// CheckResult describes a certificate that passed [Certificate.Check].
type CheckResult struct {
	// Certificate is the certificate as read again from the signed bytes. Use
	// its Key, KeyID, Extensions and CriticalOptions, not those of a value that
	// may have been changed since it was parsed.
	Certificate *Certificate
	// Authority is the entry of [CheckOptions.Authorities] that signed.
	Authority *PublicKey
	// ForceCommand is the command of force-command, empty when there is none.
	// It is set only if the caller named [OptionForceCommand] as enforced, and
	// the caller must then run it in place of what the user asked for.
	ForceCommand string
	// RevocationChecked says that a revocation list was given and does not
	// revoke the certificate. When false nothing is known about revocation.
	RevocationChecked bool
	// Signature describes the signature of the authority. For a security key it
	// says whether it was touched, which Check does not require.
	Signature *SignatureResult
	// Warnings lists the legacy algorithms of the two keys and the signature.
	Warnings []policy.Decision
}

// CertificateFault says why [Certificate.Check] refused a certificate.
type CertificateFault int

// The faults. A bad signature and revocation have their own errors.
const (
	// FaultAuthority: the key that signed is not a trusted one.
	FaultAuthority CertificateFault = iota + 1
	// FaultType: a user certificate where a host certificate was wanted, or the
	// reverse.
	FaultType
	// FaultValidity: not yet valid, or expired.
	FaultValidity
	// FaultPrincipal: the certificate is not for the name asked about.
	FaultPrincipal
	// FaultSourceAddress: the client's address is not allowed, or not known.
	FaultSourceAddress
	// FaultCriticalOption: a critical option that is not enforced, or whose
	// value cannot be read.
	FaultCriticalOption
	// FaultExtension: an extension that is a flag carries data.
	FaultExtension
)

// CertificateError is the error of a certificate that [Certificate.Check]
// refuses. An untrusted authority matches onecrypto.ErrWrongKey, a critical
// option that is not enforced onecrypto.ErrUnsupported, one that cannot be read
// and a flag extension with data onecrypto.ErrFormat, and the rest onecrypto.ErrPolicy.
type CertificateError struct {
	Fault CertificateFault
	// Option is the name of the critical option or extension at fault. It comes
	// from the certificate.
	Option string

	category error
	msg      string
}

func (e *CertificateError) Error() string { return "sshkey: " + e.msg }

// Unwrap returns the category of the error.
func (e *CertificateError) Unwrap() error { return e.category }

func refused(fault CertificateFault, category error, msg string) error {
	return &CertificateError{Fault: fault, category: category, msg: msg}
}

func refusedOption(name string, category error, msg string) error {
	return &CertificateError{Fault: FaultCriticalOption, Option: name, category: category, msg: msg}
}

// signedCopy reads the certificate again from what was parsed, so that nothing
// changed in the exported fields is taken for signed.
func (c *Certificate) signedCopy() (*Certificate, error) {
	if c == nil || c.signed == nil {
		return nil, errSignature
	}
	fresh, err := parseCertificate(AppendString(bytes.Clone(c.signed), c.signature), parseOptions{dsa: true})
	if err != nil {
		return nil, err
	}
	fresh.Comment = c.Comment
	return fresh, nil
}

// Check reports whether the certificate may be used, by the name, at the time
// and from the address given in opts. It is the check to make before relying on
// a user or a host certificate; [Certificate.VerifySignature] is only a part of
// it. Every one of these must hold:
//
//   - the key that signed is one of opts.Authorities, and the signature, by one
//     of opts.Algorithms, verifies;
//   - the certificate is of opts.CertType;
//   - the time lies in its validity period;
//   - opts.Principal is one of its principals;
//   - opts.ClientAddress is allowed by source-address, if it has one;
//   - every other critical option is one the caller enforces;
//   - opts.Revoked, if given, revokes neither the certificate, its key nor its
//     authority;
//   - the policy accepts both keys, and the certificate keeps the rules of
//     [ParseStrictCertificate].
//
// Extensions grant permissions and are left to the caller: what a certificate
// does not list is not permitted. The extensions of PROTOCOL.certkeys and
// no-touch-required are flags: as sshd, Check refuses a user certificate in
// which one of them carries data. Other extensions are not looked at.
//
// A certificate is public. Check does not show that the other side holds the
// private key: verify its signature over the session with the Key of the
// result. For a security key, require [SignatureResult.UserPresent] of that
// signature unless the certificate has no-touch-required, and UserVerified if
// it has verify-required.
//
// The result is nil unless the error is. A revoked certificate gives an error
// matching [ErrRevoked], whatever else is wrong with it, even when its
// signature does not verify; a signature that does not verify one matching
// onecrypto.ErrTampered; an algorithm or key that is refused
// onecrypto.ErrPolicy or onecrypto.ErrUnsupported. The other refusals are a
// *[CertificateError]. When more than one thing is wrong, one of them is
// reported.
func (c *Certificate) Check(opts *CheckOptions) (*CheckResult, error) {
	if opts == nil {
		opts = &CheckOptions{}
	}
	fresh, err := c.signedCopy()
	if err != nil {
		return nil, err
	}
	// A known revocation is reported ahead of everything else.
	if opts.Revoked != nil {
		if err := opts.Revoked.CheckCertificate(fresh); err != nil {
			return nil, err
		}
	}
	at := opts.Time
	if at.IsZero() {
		at = time.Now()
	}
	res := &CheckResult{Certificate: fresh, RevocationChecked: opts.Revoked != nil}
	if res.Authority, err = trusted(opts.Authorities, fresh.SignatureKey); err != nil {
		return nil, err
	}
	p := opts.Policy
	if p == nil {
		p = stdpolicy.Get()
	}
	algorithms := opts.Algorithms
	if algorithms == nil {
		algorithms = slices.DeleteFunc(SignatureAlgorithms(), func(a string) bool { return a == SignatureWebAuthn })
	}
	if res.Signature, err = fresh.VerifySignatureUnder(algorithms, p, at); err != nil {
		return nil, err
	}
	res.Warnings = slices.Clone(res.Signature.Warnings)
	d := judgeKey(p, fresh.Key.key, at)
	if err := d.Err(); err != nil {
		return nil, err
	}
	if d.Verdict != policy.Accepted {
		res.Warnings = append(res.Warnings, d)
	}
	if fresh.CertType != opts.CertType {
		return nil, refused(FaultType, errs.ErrPolicy, "the certificate is of the other type")
	}
	if !fresh.ValidAt(at) {
		return nil, refused(FaultValidity, errs.ErrPolicy, "the certificate is not valid at this time")
	}
	if !fresh.names(opts.Principal, opts.AllowNoPrincipals) {
		return nil, refused(FaultPrincipal, errs.ErrPolicy, "the certificate is not for this principal")
	}
	for _, o := range fresh.CriticalOptions {
		if err := opts.option(fresh.CertType, o, res); err != nil {
			return nil, err
		}
	}
	if fresh.CertType == UserCertificate {
		for _, e := range fresh.Extensions {
			if len(e.Data) != 0 && isFlag(e.Name) {
				return nil, &CertificateError{Fault: FaultExtension, Option: e.Name, category: errs.ErrFormat, msg: "a flag extension with data"}
			}
		}
	}
	return res, nil
}

// isFlag reports whether the extension is one whose data is empty
// (PROTOCOL.certkeys, "Extensions").
func isFlag(name string) bool {
	switch name {
	case ExtensionNoTouchRequired, ExtensionPermitX11, ExtensionPermitAgent,
		ExtensionPermitPortForward, ExtensionPermitPTY, ExtensionPermitUserRC:
		return true
	}
	return false
}

func judgeKey(p *policy.Policy, key crypto.PublicKey, at time.Time) policy.Decision {
	if _, ok := key.(*dsa.PublicKey); ok {
		return p.Check(policy.DSA, policy.UseVerify, at)
	}
	return p.CheckKey(key, policy.UseVerify, at)
}

func trusted(authorities []*PublicKey, signer *PublicKey) (*PublicKey, error) {
	restricted := false
	for _, a := range authorities {
		if !a.Equal(signer) {
			continue
		}
		if a.Options == "" || strings.EqualFold(a.Options, "cert-authority") {
			return a, nil
		}
		restricted = true
	}
	if restricted {
		return nil, refused(FaultAuthority, errs.ErrUnsupported, "the authority has options that are not applied here")
	}
	return nil, refused(FaultAuthority, errs.ErrWrongKey, "the certificate is not signed by a trusted authority")
}

func (c *Certificate) names(name string, allowNone bool) bool {
	if name == "" || len(name) > maxCheckedName {
		return false
	}
	if len(c.Principals) == 0 {
		return allowNone
	}
	if c.CertType == HostCertificate {
		return slices.ContainsFunc(c.Principals, func(p string) bool { return sshglob.Match(p, name) })
	}
	return slices.Contains(c.Principals, name)
}

// option holds one critical option. PROTOCOL.certkeys: "an implementation must
// refuse to authorise a key that has an unrecognised option".
func (opts *CheckOptions) option(certType uint32, o Option, res *CheckResult) error {
	// PROTOCOL.certkeys defines these for user certificates only.
	switch o.Name {
	case OptionSourceAddress, OptionForceCommand, OptionVerifyRequired:
		if certType != UserCertificate {
			return refusedOption(o.Name, errs.ErrUnsupported, "a host certificate with an option of user certificates")
		}
	}
	if o.Name == OptionSourceAddress {
		list, ok := o.Text()
		ranges, valid := sourceRanges(strings.Split(list, ","))
		if !ok || !valid {
			return refusedOption(o.Name, errs.ErrFormat, "malformed source-address")
		}
		addr := opts.ClientAddress.Unmap().WithZone("")
		if !addr.IsValid() {
			return refused(FaultSourceAddress, errs.ErrPolicy, "the certificate is limited to source addresses and the client's is not known")
		}
		if !slices.ContainsFunc(ranges, func(r netip.Prefix) bool { return r.Contains(addr) }) {
			return refused(FaultSourceAddress, errs.ErrPolicy, "the certificate does not allow the client's address")
		}
		return nil
	}
	if !slices.Contains(opts.EnforcedOptions, o.Name) {
		return refusedOption(o.Name, errs.ErrUnsupported, "a critical option that is not enforced")
	}
	switch o.Name {
	case OptionForceCommand:
		command, ok := o.Text()
		if !ok || command == "" {
			return refusedOption(o.Name, errs.ErrFormat, "malformed force-command")
		}
		res.ForceCommand = command
	case OptionVerifyRequired:
		if len(o.Data) != 0 {
			return refusedOption(o.Name, errs.ErrFormat, "malformed verify-required")
		}
	}
	return nil
}

// sourceRanges reads the entries of a source-address list: addresses and CIDR
// ranges with no address bits set beyond the prefix. One bad entry spoils the
// list.
func sourceRanges(entries []string) ([]netip.Prefix, bool) {
	var out []netip.Prefix
	for _, e := range entries {
		if strings.Contains(e, "/") {
			p, err := netip.ParsePrefix(e)
			if err != nil || p != p.Masked() {
				return nil, false
			}
			out = append(out, p)
		} else {
			a, err := netip.ParseAddr(e)
			if err != nil || a.Zone() != "" {
				return nil, false
			}
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out, len(out) > 0
}
