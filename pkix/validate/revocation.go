package validate

import (
	"bytes"
	"crypto/sha256"
	"encoding/asn1"
	"math/big"
	"slices"
	"time"

	"recursiveai.org/go/onecrypto/pkix"
)

// Revocation from supplied data: CRLs by RFC 5280 6.3.3 and OCSP responses by
// RFC 6960. A revocation from an authorised signer counts wherever it is found;
// only current, in-scope data can show a certificate good.

var (
	oidCRLNumber      = asn1.ObjectIdentifier{2, 5, 29, 20}
	oidReasonCode     = asn1.ObjectIdentifier{2, 5, 29, 21}
	oidInvalidityDate = asn1.ObjectIdentifier{2, 5, 29, 24}
	oidDeltaCRL       = asn1.ObjectIdentifier{2, 5, 29, 27}
	oidIDP            = asn1.ObjectIdentifier{2, 5, 29, 28}
	oidCertIssuer     = asn1.ObjectIdentifier{2, 5, 29, 29}
	oidOCSPNonce      = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 2}
)

const allReasons = pkix.FlagKeyCompromise | pkix.FlagCACompromise | pkix.FlagAffiliationChanged |
	pkix.FlagSuperseded | pkix.FlagCessationOfOperation | pkix.FlagCertificateHold |
	pkix.FlagPrivilegeWithdrawn | pkix.FlagAACompromise

// maxNestedSigners is how deep the validation of revocation signers goes.
const maxNestedSigners = 4

// crlIndex is a list read once.
type crlIndex struct {
	id      string
	entries map[string][]pkix.RevokedEntry
	// Extensions of the list.
	idp    *pkix.IssuingDistributionPoint
	idpRaw []byte
	number *big.Int
	base   *big.Int // set for a delta list
	// unusable says why the list may not be relied on at all.
	unusable            string
	duplicate, noNumber bool
}

func serialKey(n *big.Int) string {
	sign := "+"
	if n.Sign() < 0 {
		sign = "-"
	}
	return sign + string(n.Bytes())
}

func (e *engine) index(c *pkix.CRL) *crlIndex {
	if x, ok := e.crls[c]; ok {
		return x
	}
	sum := sha256.Sum256(c.Raw)
	x := &crlIndex{id: string(sum[:]), entries: map[string][]pkix.RevokedEntry{}}
	e.crls[c] = x
	critical := func(list pkix.Extensions, known ...asn1.ObjectIdentifier) {
		for _, ext := range list {
			if ext.Critical && !slices.ContainsFunc(known, ext.ID.Equal) {
				x.unusable = "it has a critical extension that is not processed"
			}
		}
	}
	// RFC 5280 5.2: the critical extensions that are understood here.
	critical(c.Extensions, oidIDP, oidDeltaCRL, oidAuthorityKeyID, oidCRLNumber, oidIssuerAltName)
	var err error
	if x.idp, err = c.Extensions.IssuingDistributionPoint(); err != nil {
		x.unusable = "its issuing distribution point cannot be read"
	}
	if ext, ok := c.Extensions.Find(oidIDP); ok {
		x.idpRaw = ext.Value
	}
	if x.number, err = c.Extensions.CRLNumber(); err != nil {
		x.unusable = "its number cannot be read"
	}
	if ext, ok := c.Extensions.Find(oidCRLNumber); !ok || ext.Critical {
		x.noNumber = true
	}
	if x.base, err = c.Extensions.DeltaCRLIndicator(); err != nil {
		x.unusable = "its delta indicator cannot be read"
	}
	for entry := range c.Entries() {
		// RFC 5280 5.3.
		critical(entry.Extensions, oidReasonCode, oidInvalidityDate, oidCertIssuer)
		if _, _, err := entry.Reason(); err != nil {
			x.unusable = "an entry's reason cannot be read"
		}
		key := serialKey(entry.SerialNumber)
		for _, other := range x.entries[key] {
			if sameIssuer(c, other, entry) {
				x.duplicate = true
			}
		}
		// Bounded, so that a repeated serial number costs no more than this.
		if len(x.entries[key]) < 16 {
			x.entries[key] = append(x.entries[key], entry)
		} else {
			x.unusable = "it lists one serial number too often"
		}
	}
	return x
}

func sameIssuer(c *pkix.CRL, a, b pkix.RevokedEntry) bool {
	name := func(e pkix.RevokedEntry) string {
		for _, g := range e.Issuer {
			if g.Kind == pkix.DirectoryName {
				return g.Directory.MatchKey()
			}
		}
		return ""
	}
	return name(a) == name(b)
}

// find returns the entry for the certificate with this issuer and serial.
func (x *crlIndex) find(c *pkix.CRL, issuer pkix.Name, serial *big.Int) *pkix.RevokedEntry {
	for _, entry := range x.entries[serialKey(serial)] {
		if entry.Issuer == nil {
			if c.Issuer.Match(issuer) {
				return &entry
			}
			continue
		}
		for _, g := range entry.Issuer {
			if g.Kind == pkix.DirectoryName && g.Directory.Match(issuer) {
				return &entry
			}
		}
	}
	return nil
}

func (e *engine) revocationStatus(a *attempt, req request) {
	n := len(a.path) - 1
	for p := range n {
		r := e.status(a.path[p], a.path[p+1], a.path[n], req.depth)
		a.revocation[p] = r
		required := e.o.Revocation == RequireAll || e.o.Revocation == RequireEndEntity && p == 0
		switch {
		case r.Status == Revoked:
			a.fail(RuleRevocation, p, "RFC 5280 6.1.3 (a)(3)", "the certificate is revoked")
		case r.Status == Unknown && required:
			outcome := Undecided
			if e.o.AllowUnknownRevocation {
				outcome = Warned
			}
			a.add(RuleRevocation, outcome, p, "RFC 5280 6.3", "the revocation status is not known")
		}
	}
}

// evidence collects what the data says about one certificate.
type evidence struct {
	e        *engine
	result   Revocation
	reasons  pkix.ReasonFlags // shown good by CRLs
	response bool             // shown good by a response
}

func (v *evidence) note(s string) {
	if len(v.result.Notes) < 16 && !slices.Contains(v.result.Notes, s) {
		v.result.Notes = append(v.result.Notes, s)
	}
}

// revoke records a revocation, unless the past-time model sets it aside.
func (v *evidence) revoke(at time.Time, reason pkix.RevocationReason, hasReason bool) (stands bool) {
	if v.e.o.PastTime && at.After(v.e.o.Time) && hasReason {
		// EN 319 102-1 5.6.2.1: only a compromise reaches back.
		switch reason.String() {
		case "unspecified", "keyCompromise", "cACompromise", "aACompromise":
		default:
			v.note("revoked after the reference time")
			return false
		}
	}
	if v.result.Status != Revoked || at.Before(v.result.At) {
		v.result.Status, v.result.At, v.result.Reason, v.result.HasReason = Revoked, at, reason, hasReason
	}
	return true
}

// covers reports whether good data issued at thisUpdate can speak for the
// reference time.
func (v *evidence) covers(thisUpdate time.Time) bool {
	return !v.e.o.PastTime || !thisUpdate.Before(v.e.o.Time)
}

func permanent(reason pkix.RevocationReason, has bool) bool {
	return !has || reason.String() != "certificateHold"
}

func (e *engine) status(n, issuer, anchor *node, depth int) Revocation {
	v := &evidence{e: e}
	used := 0
	e.fromCRLs(v, &used, n, issuer, anchor, depth)
	e.fromOCSP(v, &used, n, issuer, anchor, depth)
	if v.result.Status != Revoked && (v.reasons&allReasons == allReasons || v.response) {
		v.result.Status = Good
	}
	return v.result
}

// more counts a piece of data about one certificate against the limit.
func (e *engine) more(used *int) bool {
	if *used >= e.limits.MaxRevocationData {
		e.limit()
		return false
	}
	*used++
	return true
}

func namesContain(list []pkix.GeneralName, name pkix.Name) bool {
	return slices.ContainsFunc(list, func(g pkix.GeneralName) bool {
		return g.Kind == pkix.DirectoryName && g.Directory.Match(name)
	})
}

// scope returns the reasons a list covers for the certificate (RFC 5280 6.3.3
// (b) and (d)), none when the certificate is outside it.
func scope(c *pkix.CRL, x *crlIndex, n *node) pkix.ReasonFlags {
	cert, info, idp := n.cert, n.read(), x.idp
	isCA := info.isCA()
	if idp != nil && (idp.OnlyUserCerts && isCA || idp.OnlyCACerts && !isCA || idp.OnlyAttributeCerts) {
		return 0
	}
	indirect := idp != nil && idp.Indirect
	// The points the certificate names, and the one every certificate has: its
	// issuer.
	points := append(slices.Clip(info.crldp), pkix.DistributionPoint{})
	if len(points) > 16 {
		points = append(points[:15:15], pkix.DistributionPoint{})
	}
	var covered pkix.ReasonFlags
	for i, dp := range points {
		implicit := i == len(points)-1
		if dp.CRLIssuer != nil {
			if !indirect || !namesContain(dp.CRLIssuer, c.Issuer) {
				continue
			}
		} else if !c.Issuer.Match(cert.Issuer) {
			continue
		}
		if idp != nil && (idp.FullName != nil || idp.RelativeName != nil) {
			listNames := pointNames(idp.FullName, idp.RelativeName, c.Issuer)
			var certNames []pkix.GeneralName
			switch {
			case implicit:
				certNames = []pkix.GeneralName{{Kind: pkix.DirectoryName, Directory: cert.Issuer}}
			case dp.FullName != nil || dp.RelativeName != nil:
				base := cert.Issuer
				if dp.CRLIssuer != nil {
					base = c.Issuer
				}
				certNames = pointNames(dp.FullName, dp.RelativeName, base)
			default:
				certNames = dp.CRLIssuer
			}
			if !shareName(listNames, certNames) {
				continue
			}
		}
		reasons := pkix.ReasonFlags(allReasons)
		if dp.HasReasons {
			reasons &= dp.Reasons
		}
		if idp != nil && idp.HasReasons {
			reasons &= idp.OnlySomeReasons
		}
		covered |= reasons
	}
	return covered
}

func pointNames(full []pkix.GeneralName, relative pkix.RDN, base pkix.Name) []pkix.GeneralName {
	if relative == nil {
		return full
	}
	name := pkix.Name{RDNs: append(slices.Clip(base.RDNs), relative)}
	return []pkix.GeneralName{{Kind: pkix.DirectoryName, Directory: name}}
}

func shareName(a, b []pkix.GeneralName) bool {
	if len(a) > 64 {
		a = a[:64]
	}
	if len(b) > 64 {
		b = b[:64]
	}
	return slices.ContainsFunc(a, func(x pkix.GeneralName) bool {
		return slices.ContainsFunc(b, func(y pkix.GeneralName) bool {
			switch {
			case x.Kind != y.Kind:
				return false
			case x.Kind == pkix.DirectoryName:
				return x.Directory.Match(y.Directory)
			}
			return bytes.Equal(x.Raw, y.Raw)
		})
	})
}

type usableCRL struct {
	list *pkix.CRL
	x    *crlIndex
	// self means the certificate asked about signed it, so it can revoke but
	// not vouch.
	self bool
}

// delegatesToItself reports whether the certificate names itself as the issuer
// of the lists about it: whoever signed it said so, and only then may its own
// list show it unrevoked.
func delegatesToItself(n *node) bool {
	return slices.ContainsFunc(n.read().crldp, func(dp pkix.DistributionPoint) bool {
		return namesContain(dp.CRLIssuer, n.name)
	})
}

func (e *engine) fromCRLs(v *evidence, used *int, n, issuer, anchor *node, depth int) {
	cert := n.cert
	var complete, deltas []usableCRL
	for _, c := range e.o.CRLs {
		if c == nil {
			continue
		}
		direct := c.Issuer.Match(cert.Issuer)
		if !direct && !slices.ContainsFunc(n.read().crldp, func(dp pkix.DistributionPoint) bool {
			return namesContain(dp.CRLIssuer, c.Issuer)
		}) {
			continue
		}
		if !e.more(used) {
			break
		}
		x := e.index(c)
		if !direct && (x.idp == nil || !x.idp.Indirect) {
			continue
		}
		switch {
		case x.unusable != "":
			v.note("a CRL was not used: " + x.unusable)
			continue
		case !e.o.LenientStructure && (x.noNumber || x.duplicate):
			v.note("a CRL was not used: it is not written as RFC 5280 5.2 requires")
			continue
		}
		ok, self := e.crlSigner(c, x, n, issuer, anchor, depth)
		if !ok {
			v.note("a CRL was not used: no authorised signer verifies it")
			continue
		}
		u := usableCRL{c, x, self}
		if x.base == nil {
			complete = append(complete, u)
		} else {
			deltas = append(deltas, u)
		}
	}
	current := func(c *pkix.CRL) bool {
		// RFC 5280 5.1.2.5: nextUpdate is required.
		return !c.ThisUpdate.After(e.o.DataTime) && !c.NextUpdate.IsZero() && !c.NextUpdate.Before(e.o.DataTime)
	}
	// record takes in one entry and reports whether it leaves the certificate
	// unrevoked at the reference time.
	record := func(entry *pkix.RevokedEntry, fresh bool) (clear bool) {
		reason, has, err := entry.Reason()
		if err != nil || has && reason.String() == "removeFromCRL" {
			return false
		}
		if fresh || permanent(reason, has) {
			if !fresh {
				v.note("revoked by a CRL that is not current")
			}
			return !v.revoke(entry.RevocationDate, reason, has)
		}
		v.note("a CRL that is not current puts the certificate on hold")
		return false
	}
	for _, u := range complete {
		covered := scope(u.list, u.x, n)
		entry := u.x.find(u.list, cert.Issuer, cert.SerialNumber)
		fresh := current(u.list)
		// RFC 5280 5.2.4: a delta list applies to a complete list of the same
		// issuer and scope that is at least as new as its base.
		for _, d := range deltas {
			if !d.list.Issuer.Match(u.list.Issuer) || !bytes.Equal(d.x.idpRaw, u.x.idpRaw) ||
				u.x.number == nil || u.x.number.Cmp(d.x.base) < 0 || !current(d.list) {
				continue
			}
			change := d.x.find(d.list, cert.Issuer, cert.SerialNumber)
			if change == nil {
				continue
			}
			if reason, has, _ := change.Reason(); has && reason.String() == "removeFromCRL" {
				// RFC 5280 5.3.1: only a hold can be lifted, and not by
				// the certificate it is on.
				if entry != nil && !d.self {
					if r, has, _ := entry.Reason(); has && r.String() == "certificateHold" {
						entry = nil
					}
				}
				continue
			}
			record(change, true)
		}
		if entry != nil && !record(entry, fresh) {
			continue
		}
		switch {
		case !fresh:
			v.note("a CRL is not current")
		case (!u.self || delegatesToItself(n)) && v.covers(u.list.ThisUpdate):
			v.reasons |= covered
		}
	}
	if len(complete) == 0 {
		for _, d := range deltas {
			if entry := d.x.find(d.list, cert.Issuer, cert.SerialNumber); entry != nil {
				record(entry, current(d.list))
			}
		}
	}
}

// crlSigner finds who signed the list and whether that certificate may speak
// about n (RFC 5280 6.3.3 (f) and (g)).
func (e *engine) crlSigner(c *pkix.CRL, x *crlIndex, n, issuer, anchor *node, depth int) (ok, self bool) {
	name := c.Issuer.MatchKey()
	tried := 0
	try := func(s *node) bool {
		if s.nameKey != name || tried >= e.limits.MaxCandidates {
			return false
		}
		if s.cert != nil && !s.read().has(1<<6) {
			return false
		}
		tried++
		if e.verify("crl"+x.id, s.key, c.SignatureAlgorithm, c.RawTBS, c.Signature, e.o.DataTime).err != nil {
			return false
		}
		switch {
		// The issuer and the anchor are what this path already rests on.
		case s.identity == issuer.identity || s.identity == anchor.identity:
			return true
		case s.identity == n.identity:
			self = true
			return true
		}
		return e.authorisedSigner(s, anchor, depth)
	}
	if try(issuer) || try(anchor) {
		return true, self
	}
	for _, s := range e.byName[name] {
		if try(s) {
			return true, self
		}
	}
	return false, false
}

// authorisedSigner validates a separate signer of revocation data up to the
// anchor of the path it speaks about.
func (e *engine) authorisedSigner(s, anchor *node, depth int) bool {
	if e.inUse[s.identity] {
		// Its validation is what brought us here; going round again adds
		// nothing.
		e.assumed++
		return true
	}
	if s.cert == nil || e.o.Time.Before(s.cert.NotBefore) || e.o.Time.After(s.cert.NotAfter) {
		return false
	}
	key := s.id + anchor.id
	if ok, done := e.signerOK[key]; done {
		return ok
	}
	if depth >= maxNestedSigners || e.signers >= e.limits.MaxSigners {
		e.limit()
		return false
	}
	e.signers++
	assumed := e.assumed
	e.inUse[s.identity] = true
	found := e.build(s, request{anchors: []*node{anchor}, nested: true, depth: depth + 1})
	delete(e.inUse, s.identity)
	ok := found.best != nil && found.best.verdict() == Valid
	// An answer that leaned on an assumption holds only here.
	if assumed == e.assumed {
		e.signerOK[key] = ok
	}
	return ok
}

func (e *engine) fromOCSP(v *evidence, used *int, n, issuer, anchor *node, depth int) {
	cert, by := n.cert, issuer.certificate()
	for _, r := range e.o.OCSP {
		if r == nil {
			continue
		}
		var mine []pkix.OCSPSingleResponse
		for _, s := range r.Responses {
			if s.CertID.SerialNumber != nil && s.CertID.SerialNumber.Cmp(cert.SerialNumber) == 0 &&
				len(mine) < 4 && s.CertID.Matches(cert, by) {
				mine = append(mine, s)
			}
		}
		if len(mine) == 0 {
			continue
		}
		if !e.more(used) {
			return
		}
		if !e.ocspSigner(v, r, issuer, anchor, depth) {
			v.note("an OCSP response was not used: no authorised responder verifies it")
			continue
		}
		if hasCritical(r.Extensions, oidOCSPNonce) {
			v.note("an OCSP response was not used: it has a critical extension that is not processed")
			continue
		}
		for _, s := range mine {
			if hasCritical(s.Extensions) {
				v.note("an OCSP response was not used: it has a critical extension that is not processed")
				continue
			}
			fresh := !s.ThisUpdate.After(e.o.DataTime)
			if s.NextUpdate.IsZero() {
				fresh = fresh && e.o.DataTime.Sub(s.ThisUpdate) <= e.o.OCSPMaxAge
			} else {
				fresh = fresh && !e.o.DataTime.After(s.NextUpdate)
			}
			switch s.Status {
			case pkix.OCSPRevoked:
				if fresh || permanent(s.Reason, s.HasReason) {
					v.revoke(s.RevokedAt, s.Reason, s.HasReason)
				} else {
					v.note("an OCSP response that is not current puts the certificate on hold")
				}
			case pkix.OCSPGood:
				switch {
				case !fresh:
					v.note("an OCSP response is not current")
				case v.covers(s.ThisUpdate):
					v.response = true
				}
			default:
				v.note("the OCSP responder does not know the certificate")
			}
		}
	}
}

func hasCritical(x pkix.Extensions, known ...asn1.ObjectIdentifier) bool {
	return slices.ContainsFunc(x, func(e pkix.Extension) bool {
		return e.Critical && !slices.ContainsFunc(known, e.ID.Equal)
	})
}

// ocspSigner reports whether the response is signed by someone who may answer
// for issuer's certificates (RFC 6960 4.2.2.2): the issuer, a responder the
// caller trusts, or one the issuer delegated to.
func (e *engine) ocspSigner(v *evidence, r *pkix.OCSPBasicResponse, issuer, anchor *node, depth int) bool {
	sum := sha256.Sum256(r.Raw)
	id := "ocsp" + string(sum[:])
	verify := func(key pkix.PublicKeyInfo) bool {
		return e.verify(id, key, r.SignatureAlgorithm, r.RawTBS, r.Signature, e.o.DataTime).err == nil
	}
	if r.NamesResponder(issuer.certificate()) && verify(issuer.key) {
		return true
	}
	for _, t := range e.o.TrustedResponders {
		if t != nil && r.NamesResponder(t) && verify(t.PublicKey) {
			return true
		}
	}
	candidates := slices.Clip(r.Certificates)
	if r.ResponderName != nil {
		for _, s := range e.byName[r.ResponderName.MatchKey()] {
			candidates = append(candidates, s.cert)
		}
	}
	tried := 0
	for _, c := range candidates {
		if !r.NamesResponder(c) || !c.Issuer.Match(issuer.name) {
			continue
		}
		if tried++; tried > 8 {
			break
		}
		s := certNode(c)
		info := s.read()
		if len(info.broken) > 0 || c.Version != 3 || hasCritical(c.Extensions, processed...) ||
			!slices.ContainsFunc(info.eku, oidOCSPSigning.Equal) || !info.has(1) && !info.has(2) ||
			e.o.DataTime.Before(c.NotBefore) || e.o.DataTime.After(c.NotAfter) {
			continue
		}
		if e.certSignature(s, issuer).err != nil || !verify(s.key) {
			continue
		}
		if nocheck, err := c.Extensions.OCSPNoCheck(); err == nil && nocheck {
			return true
		}
		// Only CRLs are asked about a responder: asking OCSP would go round.
		status := &evidence{e: e}
		if !e.inUse[s.identity] {
			used := 0
			e.inUse[s.identity] = true
			e.fromCRLs(status, &used, s, issuer, anchor, depth+1)
			delete(e.inUse, s.identity)
		}
		if status.result.Status == Revoked {
			v.note("an OCSP responder is revoked")
			continue
		}
		if status.reasons&allReasons != allReasons {
			v.note("an OCSP responder's own revocation status was not checked")
		}
		return true
	}
	return false
}

// CheckOCSP says what a response tells about cert, issued by issuer, judging
// the responder's authority, the signature and the freshness by the options.
// It does not build a path: the caller vouches for issuer. A nil error means
// the question could be asked; the answer may still be Unknown.
func CheckOCSP(response *pkix.OCSPBasicResponse, cert, issuer *pkix.Certificate, o *Options) (Revocation, error) {
	var opts Options
	if o != nil {
		opts = *o
	}
	if opts.Time.IsZero() {
		opts.Time = time.Now()
	}
	if response == nil || cert == nil || issuer == nil {
		return Revocation{}, errMissing
	}
	opts.OCSP = []*pkix.OCSPBasicResponse{response}
	e := newEngine(opts)
	by := certNode(issuer)
	v := &evidence{e: e}
	used := 0
	e.fromOCSP(v, &used, certNode(cert), by, by, 0)
	if v.result.Status != Revoked && v.response {
		v.result.Status = Good
	}
	return v.result, nil
}
