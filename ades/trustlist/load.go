package trustlist

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/x509"
	"slices"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/stdpolicy"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/xmldsig"
)

// Fetch returns the list a pointer of the list of lists gives the location of.
// How it is obtained is the caller's business; what it returns is untrusted
// until its signature has been checked.
type Fetch func(ctx context.Context, location string) ([]byte, error)

// Options says what to trust in [Load].
type Options struct {
	// Signers are the certificates the list of lists may be signed with. They
	// are the root of all trust here. Without one nothing is used.
	Signers []*x509.Certificate
	// PKIXSigners is Signers in the form that also holds keys crypto/x509
	// cannot; set one of the two.
	PKIXSigners []*pkix.Certificate
	// Time is the instant at which lists must be current. Zero means now.
	Time time.Time
	// Territories limits the national lists loaded to these country codes.
	// Empty means all.
	Territories []string
	// AllowUnverified uses a list for whose signature there is no certificate
	// to check it with: Signers empty, or a pointer naming none. Its content
	// is then only as trustworthy as the way it was fetched. A signature that
	// is checked and fails is refused all the same.
	AllowUnverified bool
	// MaxLists is the most national lists loaded. Default 64.
	MaxLists int
	// Limits bounds the reading of each list.
	Limits Limits
	// Policy judges the algorithms of list signatures. Nil means
	// policy.Standard.
	Policy *policy.Policy
}

// SignatureStatus is what is known about the signature of a list.
type SignatureStatus uint8

// The statuses. The zero value is SignatureNotVerified.
const (
	SignatureNotVerified SignatureStatus = iota
	SignatureValid
	SignatureInvalid
)

// String returns "not-verified", "valid" or "invalid".
func (s SignatureStatus) String() string {
	switch s {
	case SignatureValid:
		return "valid"
	case SignatureInvalid:
		return "invalid"
	}
	return "not-verified"
}

// Outcome is what became of one list.
type Outcome struct {
	Territory string
	Location  string
	Signature SignatureStatus
	// Used is true when the list's content counts.
	Used bool
	// Expired is true when the list is past its next update, or closed.
	Expired bool
	// Err says why the list is not used.
	Err error
	// List is the content, nil when the list is not used.
	List *List
}

// Set is the lists loaded from one list of lists. It is not changed after
// [Load] and is safe for concurrent use. The zero value, and nil, trust
// nothing.
type Set struct {
	ListOfLists Outcome
	// Lists has one entry per national list the list of lists points to, by
	// territory.
	Lists []Outcome
}

// Load checks the list of lists against o.Signers, then fetches each national
// list it points to and checks it against the certificates of its pointer.
//
// The Set is returned whenever the list of lists could be read, with an error
// when nothing of it may be used: its signature does not verify (matching
// onecrypto.ErrTampered), or it is past its next update or unsigned
// (onecrypto.ErrPolicy). A national list that fails only has its Outcome say
// so. o may be nil, which uses nothing.
func Load(ctx context.Context, listOfLists []byte, fetch Fetch, o *Options) (*Set, error) {
	var opts Options
	if o != nil {
		opts = *o
	}
	if opts.Time.IsZero() {
		opts.Time = time.Now()
	}
	if opts.Policy == nil {
		opts.Policy = stdpolicy.Get()
	}
	if opts.MaxLists <= 0 {
		opts.MaxLists = 64
	}
	opts.Limits = opts.Limits.withDefaults()

	s := &Set{}
	var keys []crypto.PublicKey
	if len(opts.Signers) > 0 && len(opts.PKIXSigners) > 0 {
		return nil, formatError("set Signers or PKIXSigners, not both")
	}
	for _, c := range opts.Signers {
		if c != nil {
			keys = append(keys, c.PublicKey)
		}
	}
	for _, c := range opts.PKIXSigners {
		if c != nil {
			if key, err := c.PublicKey.Key(); err == nil {
				keys = append(keys, key)
			}
		}
	}
	top, list, err := opts.open(listOfLists, keys)
	if err != nil {
		return nil, err
	}
	top.Territory = list.Territory
	if top.Err == nil {
		switch {
		case list.Type != TypeListOfLists:
			top.Err = formatError("not a list of lists")
		case top.Expired:
			// TS 119 615 PRO-4.1.4-13: the process stops.
			top.Err = errs.New(errs.ErrPolicy, "trustlist: the list of lists is past its next update")
		}
	}
	if top.Err != nil {
		s.ListOfLists = top
		return s, top.Err
	}
	top.Used, top.List = true, list
	s.ListOfLists = top

	var pointers []Pointer
	for _, p := range list.Pointers {
		// The list of lists points to itself, and to forms for people to read.
		if p.Type == TypeListOfLists || p.MIMEType != "" && p.MIMEType != "application/vnd.etsi.tsl+xml" {
			continue
		}
		if len(opts.Territories) > 0 && !slices.Contains(opts.Territories, p.Territory) {
			continue
		}
		pointers = append(pointers, p)
	}
	if len(pointers) > opts.MaxLists {
		return nil, limited("list count")
	}
	slices.SortStableFunc(pointers, func(a, b Pointer) int { return cmp.Compare(a.Territory, b.Territory) })
	for _, p := range pointers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s.Lists = append(s.Lists, opts.member(ctx, p, fetch))
	}
	return s, nil
}

func (o *Options) member(ctx context.Context, p Pointer, fetch Fetch) Outcome {
	out := Outcome{Territory: p.Territory, Location: p.Location}
	if fetch == nil {
		out.Err = formatError("no way to fetch the list")
		return out
	}
	data, err := fetch(ctx, p.Location)
	if err != nil {
		out.Err = err
		return out
	}
	var keys []crypto.PublicKey
	for _, der := range p.Certificates {
		if key := publicKey(der); key != nil {
			keys = append(keys, key)
		}
	}
	got, list, err := o.open(data, keys)
	if err != nil {
		out.Err = err
		return out
	}
	out.Signature, out.Expired, out.Err = got.Signature, got.Expired, got.Err
	if out.Err == nil && (list.Territory != p.Territory || list.Type == TypeListOfLists) {
		out.Err = formatError("the list is not the one the pointer describes")
	}
	if out.Err == nil {
		out.Used, out.List = true, list
	}
	return out
}

// publicKey returns the key of a certificate the list of lists names, nil when
// none can be read. Only the key counts: the list of lists vouches for it.
// Real lists name certificates that are not well formed, which crypto/x509
// reads.
func publicKey(der []byte) crypto.PublicKey {
	if c, err := pkix.ParseCertificate(der, nil); err == nil {
		if key, err := c.PublicKey.Key(); err == nil {
			return key
		}
	}
	if c, err := x509.ParseCertificate(der); err == nil {
		return c.PublicKey
	}
	return nil
}

// open reads a list and checks its signature with keys. The error is for a
// list that cannot be read; a signature that does not do is in the Outcome.
func (o *Options) open(data []byte, keys []crypto.PublicKey) (Outcome, *List, error) {
	var out Outcome
	d, err := xmldsig.Parse(data, xmldsig.Limits{MaxSize: o.Limits.MaxSize})
	if err != nil {
		return out, nil, err
	}
	content := d.Root()
	if len(keys) > 0 {
		signed, err := o.verify(d, keys)
		if err != nil {
			out.Signature, out.Err = SignatureInvalid, err
		} else {
			// Only what the signature covers is read.
			out.Signature, content = SignatureValid, signed
		}
	} else if !o.AllowUnverified {
		out.Err = errs.New(errs.ErrPolicy, "trustlist: no certificate to check the signature with")
	}
	list, err := read(content, o.Limits)
	if err != nil {
		return out, nil, err
	}
	out.Expired = list.NextUpdate.IsZero() || o.Time.After(list.NextUpdate)
	return out, list, nil
}

const nsSignature = "http://www.w3.org/2000/09/xmldsig#"

// verify checks the enveloped signature of a list (TS 119 612 Annex B) and
// returns the root element as signed.
func (o *Options) verify(d *xmldsig.Document, keys []crypto.PublicKey) (xmldsig.Element, error) {
	var none xmldsig.Element
	root := d.Root()
	var signatures []xmldsig.Element
	for _, c := range root.Children() {
		if n := c.Name(); n.Space == nsSignature && n.Local == "Signature" {
			signatures = append(signatures, c)
		}
	}
	if len(signatures) != 1 {
		return none, errs.New(errs.ErrTampered, "trustlist: the list does not have one signature")
	}
	result, err := d.VerifySignature(signatures[0], &xmldsig.VerifyOptions{Keys: keys, Time: o.Time, Policy: o.Policy})
	if result == nil || len(result.Signatures) != 1 {
		return none, errs.Wrap(errs.ErrTampered, "trustlist: the signature cannot be checked", err)
	}
	s := result.Signatures[0]
	if !s.Valid || !s.CallerKey {
		return none, errs.Wrap(errs.ErrTampered, "trustlist: the signature does not verify", cmp.Or(s.Err, err))
	}
	for _, r := range s.References {
		if r.Valid && !r.Element.IsZero() && r.Element.Same(root) && s.Covers(root) {
			return r.Element, nil
		}
	}
	return none, errs.New(errs.ErrTampered, "trustlist: the signature does not cover the whole list")
}

// usable calls f for each service of each list that counts.
func (s *Set) usable(f func(*Service)) {
	if s == nil || !s.ListOfLists.Used {
		return
	}
	for _, l := range s.Lists {
		if !l.Used {
			continue
		}
		for _, p := range l.List.Providers {
			for i := range p.Services {
				f(&p.Services[i])
			}
		}
	}
}

const (
	serviceCA  = serviceTypes + "CA/"
	serviceTSA = serviceTypes + "TSA"
	serviceRCA = serviceTypes + "NationalRootCA-QC"
)

func isCA(serviceType string) bool {
	return len(serviceType) > len(serviceCA) && serviceType[:len(serviceCA)] == serviceCA || serviceType == serviceRCA
}

// Anchors returns the certificates of the certification services that were
// trusted at at, and with timestamping those of the time-stamping services as
// well, as trust anchors for a path judged at that instant. A service that was
// withdrawn, revoked or not yet granted then anchors nothing.
func (s *Set) Anchors(at time.Time, timestamping bool) []validate.Anchor {
	var out []validate.Anchor
	var seen [][]byte
	s.usable(func(service *Service) {
		i, ok := service.At(at)
		if !ok || i.Unprocessed || !active(i.Status) {
			return
		}
		stamps := len(i.Type) >= len(serviceTSA) && i.Type[:len(serviceTSA)] == serviceTSA
		if !isCA(i.Type) && !(timestamping && stamps) {
			return
		}
		for _, c := range certificatesOf(service, i) {
			if !slices.ContainsFunc(seen, func(raw []byte) bool { return bytes.Equal(raw, c.Raw) }) {
				seen = append(seen, c.Raw)
				out = append(out, validate.Anchor{Certificate: c})
			}
		}
	})
	return out
}

// certificatesOf returns the certificates of a state of a service: an earlier
// state that gives none has the service's key still.
func certificatesOf(s *Service, i *Instance) []*pkix.Certificate {
	if len(i.Certificates) > 0 {
		return i.parsed
	}
	return s.parsed
}
