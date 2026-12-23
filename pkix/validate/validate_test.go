package validate_test

import (
	"errors"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
)

type chain struct {
	ca   *pkix.Identity
	leaf *pkix.Identity
}

func newChain(t testing.TB) chain {
	t.Helper()
	ca, err := pkix.NewCA("Example Root")
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := ca.IssueTLSServer("www.example.com")
	if err != nil {
		t.Fatal(err)
	}
	return chain{ca, leaf}
}

func (c chain) options() *validate.Options {
	return &validate.Options{Anchors: validate.Anchors(c.ca.Certificate), Time: time.Now(), Revocation: validate.RequireNone}
}

func TestValidate(t *testing.T) {
	c, other := newChain(t), newChain(t)
	list, err := c.ca.Revoke(pkix.ReasonUnspecified)
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := c.ca.Revoke(pkix.ReasonUnspecified, c.leaf.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), c.leaf.Certificate.Raw...)
	tampered[len(tampered)-3] ^= 1
	bad, err := pkix.ParseCertificate(tampered, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name       string
		target     *pkix.Certificate
		change     func(*validate.Options)
		verdict    validate.Verdict
		rule       validate.Rule
		revocation validate.RevocationStatus
	}{
		{name: "good", change: func(o *validate.Options) { o.CRLs = []*pkix.CRL{list}; o.Revocation = validate.RequireAll },
			verdict: validate.Valid, revocation: validate.RevocationGood},
		{name: "no revocation data is unknown", verdict: validate.Valid, revocation: validate.RevocationUnknown},
		{name: "required and missing", change: func(o *validate.Options) { o.Revocation = validate.RequireAll },
			verdict: validate.Indeterminate, rule: validate.RuleRevocation, revocation: validate.RevocationUnknown},
		{name: "stale", change: func(o *validate.Options) {
			o.CRLs, o.Revocation, o.DataTime = []*pkix.CRL{list}, validate.RequireAll, o.Time.Add(30*24*time.Hour)
		}, verdict: validate.Indeterminate, rule: validate.RuleRevocation, revocation: validate.RevocationUnknown},
		{name: "another CA's list", change: func(o *validate.Options) {
			l, _ := other.ca.Revoke(pkix.ReasonUnspecified)
			o.CRLs, o.Revocation = []*pkix.CRL{l}, validate.RequireAll
		}, verdict: validate.Indeterminate, rule: validate.RuleRevocation, revocation: validate.RevocationUnknown},
		{name: "revoked", change: func(o *validate.Options) { o.CRLs = []*pkix.CRL{list, revoked} },
			verdict: validate.Invalid, rule: validate.RuleRevocation, revocation: validate.RevocationRevoked},
		{name: "no anchor", change: func(o *validate.Options) { o.Anchors = nil },
			verdict: validate.Invalid, rule: validate.RulePathBuilding},
		{name: "wrong anchor", change: func(o *validate.Options) { o.Anchors = validate.Anchors(other.ca.Certificate) },
			verdict: validate.Invalid, rule: validate.RulePathBuilding},
		{name: "tampered signature", target: bad, verdict: validate.Invalid, rule: validate.RulePathBuilding},
		{name: "expired", change: func(o *validate.Options) { o.Time = o.Time.AddDate(5, 0, 0) },
			verdict: validate.Invalid, rule: validate.RuleValidity},
		{name: "server name", change: func(o *validate.Options) { o.ServerName = "mail.example.com" },
			verdict: validate.Invalid, rule: validate.RuleHostName},
		{name: "path length limit", change: func(o *validate.Options) { o.Limits.MaxPathLength = 1 },
			verdict: validate.Indeterminate, rule: validate.RuleLimit},
		{name: "signature limit", change: func(o *validate.Options) {
			o.Limits.MaxSignatures, o.CRLs, o.Revocation = 1, []*pkix.CRL{list}, validate.RequireAll
		}, verdict: validate.Indeterminate, rule: validate.RuleLimit},
	} {
		t.Run(test.name, func(t *testing.T) {
			o := c.options()
			if test.change != nil {
				test.change(o)
			}
			target := c.leaf.Certificate
			if test.target != nil {
				target = test.target
			}
			r, err := validate.Validate(target, o)
			if r.Verdict != test.verdict {
				t.Fatalf("verdict %v, want %v: %v", r.Verdict, test.verdict, r.Findings)
			}
			if (err == nil) != (test.verdict == validate.Valid) {
				t.Errorf("error %v", err)
			}
			if test.rule != "" && !r.Failed(test.rule) {
				t.Errorf("%s did not fail: %v", test.rule, r.Findings)
			}
			if test.rule == validate.RuleLimit && !errors.Is(err, onecrypto.ErrLimit) {
				t.Errorf("error %v is not ErrLimit", err)
			}
			if test.verdict == validate.Valid && r.Revocation != test.revocation {
				t.Errorf("revocation %v, want %v", r.Revocation, test.revocation)
			}
		})
	}
}

func TestZeroOptionsTrustNothing(t *testing.T) {
	c := newChain(t)
	r, err := validate.Validate(c.ca.Certificate, nil)
	if r.Verdict == validate.Valid || !errors.Is(err, onecrypto.ErrPolicy) {
		t.Fatal(r.Verdict, err)
	}
	if r, err := validate.Validate(nil, nil); err == nil || r.Verdict == validate.Valid {
		t.Fatal("nil target accepted")
	}
}

// Flipping any bit of a certificate must not leave it accepted.
func TestBitFlips(t *testing.T) {
	c := newChain(t)
	raw := c.leaf.Certificate.Raw
	for i := range raw {
		changed := append([]byte(nil), raw...)
		changed[i] ^= 1
		cert, err := pkix.ParseCertificate(changed, nil)
		if err != nil {
			continue
		}
		r, _ := validate.Validate(cert, c.options())
		// The outer encoding of the signature is not itself signed; a change
		// there may still read as the same certificate.
		if r.Verdict == validate.Valid && string(cert.RawTBS) != string(c.leaf.Certificate.RawTBS) {
			t.Fatalf("octet %d changed and the certificate is still accepted", i)
		}
	}
}

func FuzzValidate(f *testing.F) {
	c := newChain(f)
	list, err := c.ca.Revoke(pkix.ReasonKeyCompromise, c.leaf.Certificate)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(c.leaf.Certificate.Raw, c.ca.Certificate.Raw, list.Raw)
	o := c.options()
	o.Limits = validate.Limits{MaxSignatures: 64, MaxSearchSteps: 256, MaxSigners: 8}
	f.Fuzz(func(t *testing.T, leaf, intermediate, crl []byte) {
		target, err := pkix.ParseCertificate(leaf, nil)
		if err != nil {
			return
		}
		opts := *o
		opts.Revocation = validate.RequireAll
		if i, err := pkix.ParseCertificate(intermediate, nil); err == nil {
			opts.Intermediates = []*pkix.Certificate{i}
		}
		if l, err := pkix.ParseCRL(crl, nil); err == nil {
			opts.CRLs = []*pkix.CRL{l}
		}
		r, err := validate.Validate(target, &opts)
		if r == nil || (err == nil) != (r.Verdict == validate.Valid) {
			t.Fatal("verdict and error disagree")
		}
	})
}
