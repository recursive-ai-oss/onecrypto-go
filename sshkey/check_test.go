package sshkey_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/sshkey"
)

// What OpenSSH's server and client did with each certificate, Check does too.
func TestCheckAgreesWithOpenSSH(t *testing.T) {
	data, err := os.ReadFile("testdata/openssh-check.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name, Certificate, Authority, Type, Principal, Client, KRL string
		Enforced                                                   []string
		Accepted                                                   bool
	}
	if err := json.Unmarshal(data, &cases); err != nil || len(cases) == 0 {
		t.Fatal(err)
	}
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, c := range cases {
		cert, err := sshkey.ParseStrictCertificate(unhex(c.Certificate))
		if err != nil {
			t.Fatal(c.Name, err)
		}
		authority, err := sshkey.ParsePublicKey(unhex(c.Authority))
		if err != nil {
			t.Fatal(c.Name, err)
		}
		opts := &sshkey.CheckOptions{Authorities: []*sshkey.PublicKey{authority}, CertType: sshkey.UserCertificate,
			Principal: c.Principal, EnforcedOptions: c.Enforced, Time: time.Unix(1800000000, 0)}
		if c.Type == "host" {
			opts.CertType = sshkey.HostCertificate
		}
		if c.Client != "" {
			opts.ClientAddress = netip.MustParseAddr(c.Client)
		}
		if c.KRL != "" {
			if opts.Revoked, err = sshkey.ParseRevocationList(unhex(c.KRL), sshkey.RevocationLimits{}); err != nil {
				t.Fatal(c.Name, err)
			}
		}
		result, err := cert.Check(opts)
		if (err == nil) != c.Accepted || (result == nil) != (err != nil) {
			t.Errorf("%s: OpenSSH accepted it: %v; Check: %v", c.Name, c.Accepted, err)
		}
	}
}

func edKey(t testing.TB) (ed25519.PrivateKey, *sshkey.PublicKey) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := sshkey.NewPublicKey(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub
}

// attempt is a certificate that passes and the options it passes under, for
// the faults below to spoil.
type attempt struct {
	template sshkey.CertificateTemplate
	opts     sshkey.CheckOptions
	alter    bool // the signature, after issuing
}

func faultIs(want sshkey.CertificateFault, category error) func(error) bool {
	return func(err error) bool {
		var e *sshkey.CertificateError
		return errors.As(err, &e) && e.Fault == want && errors.Is(err, category)
	}
}

func is(target error) func(error) bool {
	return func(err error) bool { return errors.Is(err, target) }
}

// Each condition fails alone with its own error, and no second fault lets the
// certificate through.
func TestCheckFaults(t *testing.T) {
	ca, authority := edKey(t)
	_, stranger := edKey(t)
	_, subject := edKey(t)
	source, err := sshkey.SourceAddressOption("192.0.2.0/24", "2001:db8::/32")
	if err != nil {
		t.Fatal(err)
	}
	force, err := sshkey.ForceCommandOption("/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	good := func() *attempt {
		return &attempt{
			template: sshkey.CertificateTemplate{CertType: sshkey.UserCertificate, Serial: 7, KeyID: "id", Principals: []string{"alice"},
				ValidAfter: now.Add(-time.Hour), ValidBefore: now.Add(time.Hour), CriticalOptions: []sshkey.Option{force, source}},
			opts: sshkey.CheckOptions{Authorities: []*sshkey.PublicKey{authority}, CertType: sshkey.UserCertificate, Principal: "alice",
				Time: now, ClientAddress: netip.MustParseAddr("192.0.2.9"), EnforcedOptions: []string{sshkey.OptionForceCommand},
				Revoked: &sshkey.RevocationList{}},
		}
	}
	faults := []struct {
		name  string
		spoil func(*attempt)
		want  func(error) bool
	}{
		{"untrusted authority", func(a *attempt) { a.opts.Authorities = []*sshkey.PublicKey{stranger} }, faultIs(sshkey.FaultAuthority, onecrypto.ErrWrongKey)},
		{"other type", func(a *attempt) { a.opts.CertType = sshkey.HostCertificate }, func(err error) bool {
			// A host certificate is not asked for options of user certificates.
			return faultIs(sshkey.FaultType, onecrypto.ErrPolicy)(err)
		}},
		{"expired", func(a *attempt) { a.opts.Time = now.Add(time.Hour) }, faultIs(sshkey.FaultValidity, onecrypto.ErrPolicy)},
		{"other principal", func(a *attempt) { a.opts.Principal = "mallory" }, faultIs(sshkey.FaultPrincipal, onecrypto.ErrPolicy)},
		{"other address", func(a *attempt) { a.opts.ClientAddress = netip.MustParseAddr("198.51.100.1") }, faultIs(sshkey.FaultSourceAddress, onecrypto.ErrPolicy)},
		{"unknown option", func(a *attempt) {
			a.template.CriticalOptions = append(a.template.CriticalOptions, sshkey.Option{Name: "x@example.com"})
		}, faultIs(sshkey.FaultCriticalOption, onecrypto.ErrUnsupported)},
		{"command not enforced", func(a *attempt) { a.opts.EnforcedOptions = nil }, faultIs(sshkey.FaultCriticalOption, onecrypto.ErrUnsupported)},
		{"revoked", func(a *attempt) {
			if err := a.opts.Revoked.RevokeKeyID(authority, "id"); err != nil {
				t.Fatal(err)
			}
		}, is(sshkey.ErrRevoked)},
		{"altered", func(a *attempt) { a.alter = true }, is(onecrypto.ErrTampered)},
		{"algorithm not accepted", func(a *attempt) { a.opts.Algorithms = []string{} }, is(onecrypto.ErrPolicy)},
		{"algorithm refused by policy", func(a *attempt) {
			a.opts.Policy = policy.Standard()
			a.opts.Policy.Rules[policy.Ed25519] = policy.Rule{New: policy.Rejected, Existing: policy.Rejected}
		}, is(onecrypto.ErrPolicy)},
	}
	run := func(spoil ...func(*attempt)) (*sshkey.CheckResult, error) {
		a := good()
		for _, f := range spoil {
			f(a)
		}
		cert, err := sshkey.IssueCertificate(subject, ca, &a.template)
		if err != nil {
			t.Fatal(err)
		}
		if a.alter {
			blob := bytes.Clone(cert.Blob)
			blob[len(blob)-1] ^= 1
			if cert, err = sshkey.ParseStrictCertificate(blob); err != nil {
				t.Fatal(err)
			}
		}
		return cert.Check(&a.opts)
	}
	result, err := run()
	if err != nil || !result.RevocationChecked || result.ForceCommand != "/bin/true" || !result.Authority.Equal(authority) || !result.Certificate.Key.Equal(subject) {
		t.Fatal(result, err)
	}
	for i, f := range faults {
		if result, err := run(f.spoil); result != nil || !f.want(err) {
			t.Errorf("%s: %v", f.name, err)
		}
		for _, g := range faults[i+1:] {
			result, err := run(f.spoil, g.spoil)
			if result != nil || err == nil {
				t.Errorf("%s and %s: accepted", f.name, g.name)
			}
			// A known revocation is reported whatever else is wrong.
			if (f.name == "revoked" || g.name == "revoked") && !errors.Is(err, sshkey.ErrRevoked) {
				t.Errorf("%s and %s: %v", f.name, g.name, err)
			}
		}
	}
}

func TestCheckRules(t *testing.T) {
	ca, authority := edKey(t)
	_, subject := edKey(t)
	issue := func(template sshkey.CertificateTemplate) *sshkey.Certificate {
		if template.CertType == 0 {
			template.CertType = sshkey.UserCertificate
		}
		template.NeverExpires = true
		c, err := sshkey.IssueCertificate(subject, ca, &template)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	options := func() *sshkey.CheckOptions {
		return &sshkey.CheckOptions{Authorities: []*sshkey.PublicKey{authority}, CertType: sshkey.UserCertificate, Principal: "alice"}
	}
	alice := issue(sshkey.CertificateTemplate{Principals: []string{"alice"}})

	// Nothing is trusted unless given.
	for _, o := range []*sshkey.CheckOptions{nil, {}} {
		if _, err := alice.Check(o); err == nil {
			t.Error("accepted without options")
		}
	}
	var none *sshkey.Certificate
	for _, c := range []*sshkey.Certificate{none, {}} {
		if _, err := c.Check(options()); !errors.Is(err, onecrypto.ErrTampered) {
			t.Error("no certificate:", err)
		}
	}
	if r, err := alice.Check(options()); err != nil || r.RevocationChecked || r.ForceCommand != "" {
		t.Fatal(r, err)
	}

	// What was changed after parsing is not what was signed.
	bob := issue(sshkey.CertificateTemplate{Principals: []string{"bob"}})
	bob.Principals = []string{"alice"}
	if _, err := bob.Check(options()); !errors.Is(err, onecrypto.ErrPolicy) {
		t.Error("a changed field was believed:", err)
	}

	// An authority with restrictions of its own is not taken without them.
	for value, ok := range map[string]bool{"cert-authority": true, `cert-authority,from="192.0.2.1"`: false, `from="192.0.2.1"`: false} {
		restricted := *authority
		restricted.Options = value
		o := options()
		o.Authorities = []*sshkey.PublicKey{nil, &restricted}
		if _, err := alice.Check(o); (err == nil) != ok || err != nil && !errors.Is(err, onecrypto.ErrUnsupported) {
			t.Error(value, err)
		}
	}

	anyone := issue(sshkey.CertificateTemplate{AnyPrincipal: true})
	if _, err := anyone.Check(options()); !errors.Is(err, onecrypto.ErrPolicy) {
		t.Error("no principals:", err)
	}
	o := options()
	o.AllowNoPrincipals = true
	if _, err := anyone.Check(o); err != nil {
		t.Error("no principals, allowed:", err)
	}
	o.Principal = ""
	if _, err := anyone.Check(o); err == nil {
		t.Error("accepted without a name")
	}

	host := issue(sshkey.CertificateTemplate{CertType: sshkey.HostCertificate, Principals: []string{"*.example.com"}})
	for name, ok := range map[string]bool{"web.example.com": true, "a.b.example.com": true, "example.com": false, "WEB.EXAMPLE.COM": false, "web.example.com.evil": false} {
		o := options()
		o.CertType, o.Principal = sshkey.HostCertificate, name
		if _, err := host.Check(o); (err == nil) != ok {
			t.Error(name, err)
		}
	}
	// User principals are not patterns.
	if _, err := issue(sshkey.CertificateTemplate{Principals: []string{"al*"}}).Check(options()); err == nil {
		t.Error("a pattern in a user certificate")
	}

	from := func(value, client string) error {
		c := issue(sshkey.CertificateTemplate{Principals: []string{"alice"}, CriticalOptions: []sshkey.Option{
			{Name: sshkey.OptionSourceAddress, Data: sshkey.AppendString(nil, value)}}})
		o := options()
		if client != "" {
			o.ClientAddress = netip.MustParseAddr(client)
		}
		// Naming it as enforced does not take the check away.
		o.EnforcedOptions = []string{sshkey.OptionSourceAddress}
		_, err := c.Check(o)
		return err
	}
	for _, c := range []struct {
		value, client string
		ok            bool
	}{
		{"192.0.2.1", "192.0.2.1", true},
		{"192.0.2.1", "::ffff:192.0.2.1", true},
		{"192.0.2.1", "192.0.2.2", false},
		{"2001:db8::/32", "2001:db8::1", true},
		{"fe80::/10", "fe80::1%eth0", true},
		{"0.0.0.0/0", "2001:db8::1", false},
		{"::/0", "192.0.2.1", false},
		{"192.0.2.0/24", "", false},
		{"192.0.2.1/24", "192.0.2.1", false},
		{"192.0.2.0/24,", "192.0.2.1", false},
		{"192.0.2.0/24, 192.0.2.1", "192.0.2.1", false},
		{"", "192.0.2.1", false},
	} {
		if err := from(c.value, c.client); (err == nil) != c.ok {
			t.Errorf("%q from %q: %v", c.value, c.client, err)
		}
	}

	// Options whose value cannot be what the name says.
	for _, option := range []sshkey.Option{
		{Name: sshkey.OptionForceCommand, Data: sshkey.AppendString(nil, "")},
		{Name: sshkey.OptionVerifyRequired, Data: []byte{1}},
	} {
		c := issue(sshkey.CertificateTemplate{Principals: []string{"alice"}, CriticalOptions: []sshkey.Option{option}})
		o := options()
		o.EnforcedOptions = []string{option.Name}
		if _, err := c.Check(o); !errors.Is(err, onecrypto.ErrFormat) {
			t.Error(option.Name, err)
		}
	}
}

func TestPublicKeyEqual(t *testing.T) {
	_, a := edKey(t)
	_, b := edKey(t)
	again, err := sshkey.ParsePublicKey(a.Blob)
	if err != nil {
		t.Fatal(err)
	}
	again.Comment = "elsewhere"
	var none *sshkey.PublicKey
	if !a.Equal(again) || a.Equal(b) || a.Equal(none) || none.Equal(a) || a.Equal(a.Key()) || a.Equal(nil) || (&sshkey.PublicKey{}).Equal(&sshkey.PublicKey{}) {
		t.Error("Equal")
	}
}

// PROTOCOL.certkeys gives these extensions no data, and sshd refuses a user
// certificate that has some.
func TestCheckFlagExtensionWithData(t *testing.T) {
	ca, authority := edKey(t)
	_, subject := edKey(t)
	check := func(e sshkey.Option) error {
		c, err := sshkey.IssueCertificate(subject, ca, &sshkey.CertificateTemplate{CertType: sshkey.UserCertificate,
			Principals: []string{"alice"}, NeverExpires: true, Extensions: []sshkey.Option{e}})
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Check(&sshkey.CheckOptions{Authorities: []*sshkey.PublicKey{authority}, CertType: sshkey.UserCertificate, Principal: "alice"})
		return err
	}
	for _, name := range []string{sshkey.ExtensionNoTouchRequired, sshkey.ExtensionPermitX11, sshkey.ExtensionPermitAgent,
		sshkey.ExtensionPermitPortForward, sshkey.ExtensionPermitPTY, sshkey.ExtensionPermitUserRC} {
		if err := check(sshkey.Option{Name: name}); err != nil {
			t.Error(name, err)
		}
		err := check(sshkey.Option{Name: name, Data: []byte{1}})
		var e *sshkey.CertificateError
		if !errors.As(err, &e) || e.Fault != sshkey.FaultExtension || e.Option != name || !errors.Is(err, onecrypto.ErrFormat) {
			t.Error(name, "with data:", err)
		}
	}
	if err := check(sshkey.Option{Name: "x@example.com", Data: []byte{1}}); err != nil {
		t.Error("another extension with data:", err)
	}
}

// Check takes a WebAuthn signature of the authority only when it is named.
func TestCheckWebAuthnAuthority(t *testing.T) {
	k := newWebAuthnKey(t)
	ca, _ := edKey(t)
	_, subject := edKey(t)
	c, err := sshkey.IssueCertificate(subject, ca, &sshkey.CertificateTemplate{CertType: sshkey.UserCertificate,
		Principals: []string{"alice"}, NeverExpires: true})
	if err != nil {
		t.Fatal(err)
	}
	// Put the security key in the place of the authority and sign again.
	signature := sshkey.AppendString(sshkey.AppendString(nil, c.SignatureAlgorithm), c.Signature)
	body := c.Blob[:len(c.Blob)-4-len(signature)-4-len(c.SignatureKey.Blob)]
	body = sshkey.AppendString(bytes.Clone(body), k.pub.Blob)
	if c, err = sshkey.ParseStrictCertificate(sshkey.AppendString(body, k.sign(t, body, 0x05, ""))); err != nil {
		t.Fatal(err)
	}
	opts := &sshkey.CheckOptions{Authorities: []*sshkey.PublicKey{k.pub}, CertType: sshkey.UserCertificate, Principal: "alice"}
	if r, err := c.Check(opts); r != nil || !errors.Is(err, onecrypto.ErrPolicy) {
		t.Error("by default:", err)
	}
	opts.Algorithms = []string{sshkey.SignatureWebAuthn}
	if _, err := c.Check(opts); err != nil {
		t.Error("named:", err)
	}
}
