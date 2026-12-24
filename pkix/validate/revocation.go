package validate

import (
	"bytes"
	"cmp"
	"crypto"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"hash/maphash"
	"maps"
	"math/big"
	"slices"
	"time"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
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
	oidArchiveCutoff  = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 6}
	oidExpiredCerts   = asn1.ObjectIdentifier{2, 5, 29, 60}
)

const allReasons = pkix.FlagKeyCompromise | pkix.FlagCACompromise | pkix.FlagAffiliationChanged |
	pkix.FlagSuperseded | pkix.FlagCessationOfOperation | pkix.FlagCertificateHold |
	pkix.FlagPrivilegeWithdrawn | pkix.FlagAACompromise

// maxNestedSigners is how deep the validation of revocation signers goes.
const maxNestedSigners = 4

// crlIndex is a list read once.
type crlIndex struct {
	entries map[string][]pkix.RevokedEntry
	// Extensions of the list.
	idp    *pkix.IssuingDistributionPoint
	idpRaw []byte
	number *big.Int
	base   *big.Int // set for a delta list
	// unusable says why the list may not be relied on at all.
	unusable            string
	duplicate, noNumber bool
	// keptFrom is as keptFrom returns it for expiredCertsOnCRL.
	keptFrom time.Time
}

func serialKey(n *big.Int) string {
	sign := "+"
	if n.Sign() < 0 {
		sign = "-"
	}
	return sign + string(n.Bytes())
}

// keptIndex is the index of a list as validations that share a Budget keep it.
type keptIndex struct {
	index *crlIndex
	// wanted are the serial numbers whose entries the index holds.
	wanted map[string]bool
	// serials are the seeded hashes of every serial number the list has,
	// sorted.
	serials []uint64
	seed    maphash.Seed
	// overfull is set when a wanted serial number is listed too often, which
	// makes the list unusable for whoever asks about it.
	overfull bool
}

// answers reports whether the index is the one that reading the list for wanted
// would give, as far as anyone asking about those can tell.
func (k *keptIndex) answers(wanted map[string]bool) bool {
	if k.overfull {
		return maps.Equal(wanted, k.wanted)
	}
	for key := range wanted {
		if !k.wanted[key] {
			if _, listed := slices.BinarySearch(k.serials, maphash.String(k.seed, key)); listed {
				return false
			}
		}
	}
	return true
}

func (e *engine) index(c *pkix.CRL) *crlIndex {
	if x, ok := e.crls[c]; ok {
		return x
	}
	if e.crls == nil {
		e.crls = map[*pkix.CRL]*crlIndex{}
	}
	// Under a Budget the list is read again only for a serial number that it
	// lists and that nobody has asked about before.
	share, wanted := e.o.Budget != nil, e.wanted
	if share {
		if k := e.memo.lists[c]; k != nil {
			if k.answers(wanted) {
				e.crls[c] = k.index
				return k.index
			}
			if !k.overfull {
				wanted = map[string]bool{}
				maps.Copy(wanted, k.wanted)
				maps.Copy(wanted, e.wanted)
			}
		}
	}
	x := &crlIndex{entries: map[string][]pkix.RevokedEntry{}}
	e.crls[c] = x
	kept := &keptIndex{index: x, wanted: maps.Clone(wanted), seed: maphash.MakeSeed()}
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
	x.keptFrom = keptFrom(c.Extensions, oidExpiredCerts)
	if x.base, err = c.Extensions.DeltaCRLIndicator(); err != nil {
		x.unusable = "its delta indicator cannot be read"
	}
	// Only the serial numbers that can be asked about are kept. Duplicates are
	// found by comparing seeded hashes, eight octets an entry.
	var (
		listed []uint64
		hash   maphash.Hash
		buffer []byte
	)
	hash.SetSeed(maphash.MakeSeed())
	var named *pkix.GeneralName
	issuer := ""
	for entry := range c.Entries() {
		// RFC 5280 5.3.
		critical(entry.Extensions, oidReasonCode, oidInvalidityDate, oidCertIssuer)
		if _, _, err := entry.Reason(); err != nil {
			x.unusable = "an entry's reason cannot be read"
		}
		// The issuer of an indirect list's entries carries on from one entry
		// to the next.
		if len(entry.Issuer) > 0 && &entry.Issuer[0] != named {
			named, issuer = &entry.Issuer[0], issuerKey(entry)
		}
		size := (entry.SerialNumber.BitLen() + 7) / 8
		buffer = slices.Grow(buffer[:0], 5+size)[:5+size]
		binary.BigEndian.PutUint32(buffer, uint32(size))
		buffer[4] = '+'
		if entry.SerialNumber.Sign() < 0 {
			buffer[4] = '-'
		}
		entry.SerialNumber.FillBytes(buffer[5:])
		hash.Reset()
		hash.Write(buffer)
		hash.WriteString(issuer)
		listed = append(listed, hash.Sum64())
		// The same octets as serialKey.
		if share {
			kept.serials = append(kept.serials, maphash.Bytes(kept.seed, buffer[4:]))
		}
		if !wanted[string(buffer[4:])] {
			continue
		}
		key := string(buffer[4:])
		// Bounded, so that a repeated serial number costs no more than this.
		if len(x.entries[key]) < 16 {
			x.entries[key] = append(x.entries[key], entry)
		} else {
			x.unusable = "it lists one serial number too often"
			kept.overfull = true
		}
	}
	slices.Sort(listed)
	x.duplicate = len(slices.Compact(listed)) != len(listed)
	if share {
		slices.Sort(kept.serials)
		if e.memo.lists == nil {
			e.memo.lists = map[*pkix.CRL]*keptIndex{}
		}
		e.memo.lists[c] = kept
	}
	return x
}

// keptFrom reads an extension by which the signer of revocation data says from
// when it keeps the status of expired certificates: expiredCertsOnCRL of a
// list (X.509, ISO/IEC 9594-8) or the archive cutoff of an OCSP answer (RFC
// 6960 4.4.4), both a GeneralizedTime. It returns the zero time, which says
// nothing, when the extension is absent, repeated or cannot be read.
func keptFrom(list pkix.Extensions, id asn1.ObjectIdentifier) time.Time {
	var value []byte
	found := 0
	for _, x := range list {
		if x.ID.Equal(id) {
			value, found = x.Value, found+1
		}
	}
	if found != 1 {
		return time.Time{}
	}
	e, rest, err := der.Parse(value)
	if err != nil || len(rest) != 0 || e.Constructed || !e.IsUniversal(der.TagGeneralizedTime) {
		return time.Time{}
	}
	t, err := e.Time()
	if err != nil {
		return time.Time{}
	}
	return t
}

// speaksOf reports whether data of thisUpdate can show a certificate that
// expires at notAfter unrevoked. Data issued later need not list it (RFC 5280
// 3.3), unless its signer says it has kept what it knows of certificates that
// expired at kept or afterwards.
func speaksOf(thisUpdate, kept, notAfter time.Time) bool {
	return !thisUpdate.After(notAfter) || !kept.IsZero() && !kept.After(notAfter)
}

func issuerKey(e pkix.RevokedEntry) string {
	for _, g := range e.Issuer {
		if g.Kind == pkix.DirectoryName {
			return g.Directory.MatchKey()
		}
	}
	return ""
}

// want marks the serial number of a certificate that lists may be asked about.
func (e *engine) want(c *pkix.Certificate) {
	// Only the index of a list reads these.
	if len(e.o.CRLs)+len(e.o.EmbeddedCRLs) == 0 {
		return
	}
	if c != nil && c.SerialNumber != nil {
		if e.wanted == nil {
			e.wanted = map[string]bool{}
		}
		e.wanted[serialKey(c.SerialNumber)] = true
	}
}

// entryAbout reports whether an entry of the list c is about a certificate of issuer.
func entryAbout(entry pkix.RevokedEntry, c *pkix.CRL, issuer pkix.Name) bool {
	if entry.Issuer == nil {
		return c.Issuer.Match(issuer)
	}
	return namesContain(entry.Issuer, issuer)
}

// find returns the entry for the certificate with this issuer and serial.
func (x *crlIndex) find(c *pkix.CRL, issuer pkix.Name, serial *big.Int) *pkix.RevokedEntry {
	for _, entry := range x.entries[serialKey(serial)] {
		if entryAbout(entry, c, issuer) {
			return &entry
		}
	}
	return nil
}

// onHold reports whether the list has entries for the certificate and every one
// of them is a hold, and the earliest date they give.
func (x *crlIndex) onHold(c *pkix.CRL, issuer pkix.Name, serial *big.Int) (since time.Time, only bool) {
	for _, entry := range x.entries[serialKey(serial)] {
		if !entryAbout(entry, c, issuer) {
			continue
		}
		if reason, has, err := entry.Reason(); err != nil || !has || reason != pkix.ReasonCertificateHold {
			return time.Time{}, false
		}
		if !only || entry.RevocationDate.Before(since) {
			since, only = entry.RevocationDate, true
		}
	}
	return since, only
}

func (e *engine) revocationStatus(a *attempt, req request) {
	n := len(a.path) - 1
	if n == 0 && !req.nested && a.path[0].cert != nil {
		e.anchorTarget(a)
	}
	outside := e.cas
	e.cas = a.path[1:]
	defer func() { e.cas = outside }()
	for p := range n {
		// The target of a nested validation signed revocation data.
		signer := req.nested && p == 0
		r := e.status(a.path[p], a.path[p+1], a.path[n], req.depth, signer)
		required := e.o.Revocation == RequireAll || e.o.Revocation == RequireEndEntity && p == 0
		if r.ResponderUnchecked {
			// RFC 6960 4.2.2.2.1 leaves this to local policy.
			a.add(RuleRevocation, Warned, p, "RFC 6960 4.2.2.2.1", "the status rests on an OCSP responder whose own status is not known")
			if required {
				r.Status = RevocationUnknown
			}
		}
		a.revocation[p] = r
		switch {
		case r.Status == RevocationRevoked && signer && e.historical() && !r.compromised:
			// What it signed before it was revoked for another reason than a
			// compromise stands.
			a.signerRevokedAt = r.At
		case r.Status == RevocationRevoked:
			a.fail(RuleRevocation, p, "RFC 5280 6.1.3 (a)(3)", "the certificate is revoked")
		case r.LimitReached:
			a.add(RuleRevocation, Undecided, p, "RFC 5280 6.3", "a work limit left revocation data unread")
		case r.Unread != "":
			a.add(RuleRevocation, Undecided, p, "RFC 5280 6.3", "revocation data was not read: "+r.Unread)
		case r.Status == RevocationUnknown && required:
			outcome := Undecided
			if e.o.AllowUnknownRevocation {
				outcome = Warned
			}
			a.add(RuleRevocation, outcome, p, "RFC 5280 6.3", "the revocation status is not known")
		}
	}
}

// anchorTarget reads the data about a target that is itself trusted, which a
// revocation still takes back. Nothing requires such data.
func (e *engine) anchorTarget(a *attempt) {
	t := a.path[0]
	name := t.cert.Issuer.MatchKey()
	var r Revocation
	// weight orders the answers: a revocation, then data not read, then good.
	weight := func(r Revocation) int {
		switch {
		case r.Status == RevocationRevoked:
			return 3
		case r.Unread != "":
			return 2
		case r.Status == RevocationGood:
			return 1
		}
		return 0
	}
	// The keys that verified the certificate's signature are asked. What
	// decides is then what became of the data that says it is revoked.
	e.target, e.read = t, map[string]bool{}
	tried, before := 0, e.limitCount
	for i, list := range [2][]*node{e.anchorsNamed(name), e.byName[name]} {
		for _, by := range list {
			if tried >= e.limits.MaxCandidates {
				e.limit()
				break
			}
			if !e.certSignature(t, by).ok {
				continue
			}
			tried++
			got := e.status(t, by, by, 0, false)
			// Only an anchor's key can show it good.
			if i > 0 && got.Status == RevocationGood {
				got.Status = RevocationUnknown
			}
			if weight(got) >= weight(r) {
				r = got
			}
		}
	}
	if r.Status != RevocationRevoked && e.saidRevoked(t, e.read) {
		r.Status, r.LimitReached = RevocationUnknown, r.LimitReached || e.limitCount != before
		if r.LimitReached {
			r.Unread = cmp.Or(r.Unread, "a work limit was reached")
		}
		r.Unread = cmp.Or(r.Unread, "no key at hand could check it")
	}
	a.revocation[0] = r
	switch {
	case r.Status == RevocationRevoked:
		a.fail(RuleRevocation, 0, "RFC 5280 6.1.3 (a)(3)", "the certificate is revoked")
	case r.Unread != "":
		a.add(RuleRevocation, Undecided, 0, "RFC 5280 6.3", "revocation data was not read: "+r.Unread)
	case r.Status == RevocationUnknown:
		a.add(RuleRevocation, Warned, 0, "RFC 5280 6.3", "the certificate is itself trusted and no revocation data about it was read")
	}
}

// judged records that an item of revocation data was read to an answer about
// the pinned certificate: its signature verified and what it says was weighed.
func (e *engine) judged(n *node, item string) {
	if n == e.target {
		e.read[item] = true
	}
}

// saidRevoked reports whether supplied revocation data says that the
// certificate is revoked, a list of its issuer or a response about it, whoever
// may have written it. The items in read are passed over.
func (e *engine) saidRevoked(n *node, read map[string]bool) bool {
	cert := n.cert
	for _, lists := range [2][]*pkix.CRL{e.o.CRLs, e.o.EmbeddedCRLs} {
		for _, c := range lists {
			if c == nil || !e.memo.sameName(c.Issuer, cert.Issuer) && !e.delegatedTo(n, c.Issuer) {
				continue
			}
			if !read[e.memo.digest(crypto.SHA256, c.Raw)] && listsAsRevoked(c, cert.Issuer, cert.SerialNumber) {
				return true
			}
		}
	}
	for _, responses := range [2][]*pkix.OCSPBasicResponse{e.o.OCSP, e.o.EmbeddedOCSP} {
		for _, r := range responses {
			if r != nil && slices.ContainsFunc(r.Responses, func(s pkix.OCSPSingleResponse) bool {
				if !saysRevoked(s) || s.CertID.SerialNumber == nil || s.CertID.SerialNumber.Cmp(cert.SerialNumber) != 0 {
					return false
				}
				h := s.CertID.Hash()
				return (h == 0 || string(s.CertID.IssuerNameHash) == e.memo.digest(h, cert.Issuer.Raw)) &&
					!read[e.memo.digest(crypto.SHA256, r.Raw)+string(s.CertID.Raw)]
			}) {
				return true
			}
		}
	}
	return false
}

// listsAsRevoked reports whether an entry of the list revokes the certificate
// of this issuer and serial number. It builds no index and allocates nothing
// for the entries of other serial numbers: the list may be one that nobody
// signed, as large as whoever sent it likes.
func listsAsRevoked(c *pkix.CRL, issuer pkix.Name, serial *big.Int) bool {
	// The contents octets of the serial number as an INTEGER (X.690 8.3).
	magnitude := serial
	if serial.Sign() < 0 {
		magnitude = new(big.Int).Not(serial)
	}
	want := make([]byte, magnitude.BitLen()/8+1)
	if serial.Sign() < 0 {
		new(big.Int).Add(serial, new(big.Int).Lsh(big.NewInt(1), uint(8*len(want)))).FillBytes(want)
	} else {
		serial.FillBytes(want)
	}

	options := der.Options{MaxElements: len(c.RawTBS) + 1}
	// next takes one element off b. The list has been parsed once, so a
	// failure only ends the reading.
	next := func(b *[]byte) (der.Element, bool) {
		if len(*b) == 0 {
			return der.Element{}, false
		}
		e, rest, err := options.Parse(*b)
		*b = rest
		return e, err == nil
	}
	tbs, _, err := options.Parse(c.RawTBS)
	if err != nil {
		return false
	}
	// revokedCertificates is the SEQUENCE that follows thisUpdate and the
	// optional nextUpdate (RFC 5280 5.1).
	var entries []byte
	timed := false
	for b := tbs.Content; ; {
		f, ok := next(&b)
		if !ok {
			return false
		}
		if f.IsUniversal(der.TagUTCTime) || f.IsUniversal(der.TagGeneralizedTime) {
			timed = true
		} else if timed {
			if !f.IsUniversal(der.TagSequence) {
				return false
			}
			entries = f.Content
			break
		}
	}

	// theirs says whether the entry is about a certificate of issuer. The last
	// certificateIssuer extension carries on to the entries that follow
	// (RFC 5280 5.3.3). A name costs its size to match, and whoever wrote the
	// list chose it, so each is matched once, not once an entry.
	theirs := c.Issuer.Match(issuer)
	var reason []byte
	for {
		entry, ok := next(&entries)
		if !ok {
			return false
		}
		fields := entry.Content
		number, ok := next(&fields)
		if !ok {
			return false
		}
		next(&fields) // revocationDate
		reason = nil
		// Of an extension that occurs twice the first is read, as
		// [pkix.Extensions] does.
		var hasIssuer, hasReason bool
		if extensions, ok := next(&fields); ok {
			for b := extensions.Content; ; {
				extension, ok := next(&b)
				if !ok {
					break
				}
				parts := extension.Content
				id, _ := next(&parts)
				value, ok := next(&parts)
				if ok && value.IsUniversal(der.TagBoolean) {
					value, ok = next(&parts)
				}
				if !ok {
					continue
				}
				// id-ce 29 and id-ce 21 (RFC 5280 5.3.3 and 5.3.1).
				switch string(id.Content) {
				case "\x55\x1d\x1d":
					if !hasIssuer {
						hasIssuer = true
						octets, _ := value.OctetString()
						names, err := pkix.Extensions{{ID: oidCertIssuer, Value: octets}}.CertificateIssuer()
						theirs = err == nil && namesContain(names, issuer)
					}
				case "\x55\x1d\x15":
					if !hasReason {
						hasReason = true
						reason, _ = value.OctetString()
					}
				}
			}
		}
		digits := number.Content
		for len(digits) > 1 && (digits[0] == 0 && digits[1] < 0x80 || digits[0] == 0xff && digits[1] >= 0x80) {
			digits = digits[1:]
		}
		if !theirs || !bytes.Equal(digits, want) {
			continue
		}
		// RFC 5280 5.3.1: removeFromCRL lifts a hold.
		if reason == nil {
			return true
		}
		if r, _, err := (pkix.Extensions{{ID: oidReasonCode, Value: reason}}).ReasonCode(); err != nil || r.String() != "removeFromCRL" {
			return true
		}
	}
}

// evidence collects what the data says about one certificate.
type evidence struct {
	e        *engine
	result   Revocation
	reasons  pkix.ReasonFlags // shown good by CRLs
	response bool             // shown good by a response
	// unchecked means shown good by a responder whose own status is not known.
	unchecked bool
	// signer means the certificate asked about signed revocation data: its
	// revocation is judged against the time it signed, so none is set aside.
	signer      bool
	compromised bool
	// forged means a response about the certificate has a signature that does
	// not verify under a responder entitled to answer.
	forged bool
	// Data was supplied and not read: see Revocation.
	unread  string
	limited bool
}

// missed records that data was supplied and could not be read.
func (v *evidence) missed(why string) {
	v.note(why)
	if v.unread == "" {
		v.unread = why
	}
}

func (v *evidence) note(s string) {
	if len(v.result.Notes) < 16 && !slices.Contains(v.result.Notes, s) {
		v.result.Notes = append(v.result.Notes, s)
	}
}

// revoke records a revocation, unless the past-time model sets it aside.
func (v *evidence) revoke(at time.Time, reason pkix.RevocationReason, hasReason bool) (stands bool) {
	compromise := compromised(reason, hasReason)
	v.compromised = v.compromised || compromise
	// EN 319 102-1 5.6.2.1: only a compromise reaches back, and 5.5.4: nothing
	// does past a proof that the signature is older.
	if !v.signer && v.e.o.PastTime && at.After(v.e.o.Time) && (v.e.o.PastTimeAllReasons || !compromise) {
		v.note("revoked after the reference time")
		return false
	}
	if v.result.Status != RevocationRevoked || at.Before(v.result.At) {
		v.result.Status, v.result.At, v.result.Reason, v.result.HasReason = RevocationRevoked, at, reason, hasReason
	}
	return true
}

func compromised(reason pkix.RevocationReason, has bool) bool {
	if !has {
		return true
	}
	switch reason.String() {
	case "unspecified", "keyCompromise", "cACompromise", "aACompromise":
		return true
	}
	return false
}

// historical reports whether the question is about more than what is true now,
// so that what a signer of revocation data did before it was retired counts.
func (e *engine) historical() bool { return e.o.PastTime || e.o.Freshness != FreshnessCurrent }

// inTime reports whether c was valid at t, within the clock skew allowed.
func (e *engine) inTime(c *pkix.Certificate, t time.Time) bool {
	return !t.Before(c.NotBefore.Add(-e.o.ClockSkew)) && !t.After(c.NotAfter.Add(e.o.ClockSkew))
}

// expired reports whether a signer of revocation data is no longer valid when
// the data must be current: what it signed then speaks only for the time it
// was signed.
func (e *engine) expired(c *pkix.Certificate) bool {
	return c != nil && e.o.DataTime.After(c.NotAfter.Add(e.o.ClockSkew))
}

// covers reports whether good data issued at thisUpdate can speak for the
// reference time.
func (v *evidence) covers(thisUpdate time.Time) bool {
	return v.signer || !v.e.o.PastTime || v.e.o.Freshness != FreshnessCurrent || !thisUpdate.Before(v.e.o.Time)
}

// fresh reports whether data of this age may be relied on. current is whether
// it is current at DataTime.
func (e *engine) fresh(current bool, thisUpdate time.Time) bool {
	if thisUpdate.After(e.o.DataTime.Add(e.o.ClockSkew)) {
		return false
	}
	switch e.o.Freshness {
	case FreshnessSinceTime:
		return current || !thisUpdate.Before(e.o.Time)
	case FreshnessAny:
		return true
	}
	return current
}

func permanent(reason pkix.RevocationReason, has bool) bool {
	return !has || reason.String() != "certificateHold"
}

func (e *engine) status(n, issuer, anchor *node, depth int, signer bool) Revocation {
	v := &evidence{e: e, signer: signer}
	var used [2]int
	e.fromCRLs(v, &used, n, issuer, anchor, depth)
	e.fromOCSP(v, &used, n, issuer, anchor, depth)
	return v.conclude()
}

// conclude settles the status. Data that was not read may have revoked the
// certificate, so nothing then shows it good.
func (v *evidence) conclude() Revocation {
	r := v.result
	r.compromised = v.compromised
	if r.Status == RevocationRevoked {
		return r
	}
	r.Unread, r.LimitReached = v.unread, v.limited
	if v.limited {
		const why = "a work limit left revocation data unread"
		v.note(why)
		r.Notes = v.result.Notes
		r.Unread = cmp.Or(r.Unread, why)
	}
	if v.unread == "" && !v.limited {
		switch {
		case v.reasons&allReasons == allReasons || v.response:
			r.Status = RevocationGood
		case v.unchecked:
			r.Status, r.ResponderUnchecked = RevocationGood, true
		}
	}
	return r
}

// more counts a verified piece of data about one certificate against the
// limit. Data is counted only once its signature has verified, so that data
// nobody signed cannot take the place of data somebody did.
func (v *evidence) more(used *int) bool {
	e := v.e
	if *used >= e.limits.MaxRevocationData {
		e.limit()
		v.limited = true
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

// delegatedTo reports whether the certificate names the holder of a name as an
// issuer of the lists about it.
func (e *engine) delegatedTo(n *node, name pkix.Name) bool {
	return slices.ContainsFunc(n.read().crldp, func(dp pkix.DistributionPoint) bool {
		return slices.ContainsFunc(dp.CRLIssuer, func(g pkix.GeneralName) bool {
			return g.Kind == pkix.DirectoryName && e.memo.sameName(g.Directory, name)
		})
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

// used records a list that settled something, and who signed it.
func (v *evidence) used(u usableCRL) {
	if !slices.Contains(v.result.CRLs, u.list) {
		v.result.CRLs = append(v.result.CRLs, u.list)
	}
	if u.signer != nil && !slices.Contains(v.result.Signers, u.signer) {
		v.result.Signers = append(v.result.Signers, u.signer)
	}
}

type usableCRL struct {
	list *pkix.CRL
	x    *crlIndex
	// signer is the certificate that signed the list, when it is not one the
	// path rests on.
	signer *pkix.Certificate
	// revokeOnly means the signer is being validated, further up: only what
	// its list revokes is used.
	revokeOnly bool
	// expired means the signer is no longer valid, so that the list cannot be
	// current.
	expired bool
	// self means the certificate asked about signed it: only a revocation is
	// taken from it.
	self bool
	// retired means the signer has since been revoked.
	retired bool
	// key is the public key that verified the list.
	key []byte
	// covered is the reasons the list covers for the certificate, entry what
	// it says about it, held that it says no more than that it is on hold, and
	// heldSince from when.
	covered   pkix.ReasonFlags
	entry     *pkix.RevokedEntry
	held      bool
	heldSince time.Time
}

// delegatesToItself reports whether the certificate names itself as the issuer
// of the lists about it: whoever signed it said so, and only then may its own
// list show it unrevoked.
func delegatesToItself(n *node) bool {
	return slices.ContainsFunc(n.read().crldp, func(dp pkix.DistributionPoint) bool {
		return namesContain(dp.CRLIssuer, n.name)
	})
}

func (e *engine) fromCRLs(v *evidence, used *[2]int, n, issuer, anchor *node, depth int) {
	cert := n.cert
	var complete, deltas []usableCRL
	seen := map[string]bool{}
	// The caller's lists first; what is embedded is charged to its own budget.
	outside := e.source
	for source, lists := range [2][]*pkix.CRL{e.o.CRLs, e.o.EmbeddedCRLs} {
		e.source = outside | source
		for _, c := range lists {
			if c == nil {
				continue
			}
			direct := e.memo.sameName(c.Issuer, cert.Issuer)
			if !direct && !e.delegatedTo(n, c.Issuer) {
				continue
			}
			sum := e.memo.digest(crypto.SHA256, c.Raw)
			if seen[sum] {
				continue
			}
			seen[sum] = true
			before := e.limitCount
			by := e.crlSigner(c, sum, n, issuer, anchor, depth)
			if !by.ok {
				switch {
				case e.limitCount != before:
					v.limited = true
				case by.unread != "":
					v.missed("a CRL was not used: " + by.unread)
				default:
					v.note("a CRL was not used: no authorised signer verifies it")
				}
				continue
			}
			x := e.index(c)
			if by.signer != nil && (!e.inTime(by.signer, c.ThisUpdate) || !by.revokedAt.IsZero() && !by.revokedAt.After(c.ThisUpdate)) {
				const why = "a CRL was not used: its signer could not sign it at its thisUpdate"
				if x.find(c, cert.Issuer, cert.SerialNumber) != nil {
					v.missed(why)
				} else {
					v.note(why)
				}
				continue
			}
			switch {
			case x.unusable != "":
				v.missed("a CRL was not used: " + x.unusable)
				continue
			case !direct && (x.idp == nil || !x.idp.Indirect):
				continue
			case !e.o.LenientStructure && (x.noNumber || x.duplicate):
				v.missed("a CRL was not used: it is not written as RFC 5280 5.2 requires")
				continue
			}
			// Only a list that can say something about this certificate counts,
			// so that a CA may have any number of partitions.
			entry, covered := x.find(c, cert.Issuer, cert.SerialNumber), scope(c, x, n)
			if entry == nil && covered == 0 {
				continue
			}
			if !v.more(&used[source]) {
				break
			}
			e.judged(n, sum)
			u := usableCRL{list: c, x: x, self: by.self, revokeOnly: by.revokeOnly, signer: by.signer, expired: e.expired(by.signer),
				retired: !by.revokedAt.IsZero(), key: by.key, covered: covered, entry: entry}
			if entry != nil {
				u.heldSince, u.held = x.onHold(c, cert.Issuer, cert.SerialNumber)
			}
			if x.base == nil {
				complete = append(complete, u)
			} else {
				deltas = append(deltas, u)
			}
		}
	}
	e.source = outside
	current := func(u usableCRL) bool {
		c := u.list
		// RFC 5280 5.1.2.5: nextUpdate is required.
		return e.fresh(!u.expired && !c.NextUpdate.IsZero() && !c.NextUpdate.Before(e.o.DataTime.Add(-e.o.ClockSkew)), c.ThisUpdate)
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
	// ends reports whether data issued at released can end a hold in force
	// since the given time. It is the rule for every way of releasing one.
	var lastHeld time.Time
	lookedForHolds := false
	ends := func(released, since time.Time) bool {
		// A hold in force at the time asked about is not ended by what was
		// only said after it.
		if !since.After(e.o.Time) && released.After(e.o.Time.Add(e.o.ClockSkew)) {
			return false
		}
		// Nor by what a hold was said after. What is current puts the
		// certificate on hold by itself; what is not current only counts here.
		if !lookedForHolds {
			lookedForHolds = true
			lastHeld = e.staleHold(v, n, issuer)
			for _, list := range [2][]usableCRL{complete, deltas} {
				for _, u := range list {
					if u.entry == nil || current(u) || !u.list.ThisUpdate.After(lastHeld) {
						continue
					}
					if reason, has, _ := u.entry.Reason(); !has || reason.String() != "removeFromCRL" {
						lastHeld = u.list.ThisUpdate
					}
				}
			}
		}
		return released.After(lastHeld)
	}
	// lifted reports whether a complete list issued after d shows that the hold
	// d reports is over (RFC 5280 5.3.1 and 6.3.3): a current list that could
	// show the certificate good by itself, signed with the same key, covering
	// all that d covers, and without an entry for it. Nothing else is ever
	// lifted.
	lifted := func(d usableCRL) bool {
		// A signer of revocation data is judged by when it signed, which a list
		// issued later says nothing about.
		if !d.held || v.signer && e.historical() {
			return false
		}
		i := slices.IndexFunc(complete, func(u usableCRL) bool {
			switch {
			case u.entry != nil || u.self || u.revokeOnly || u.expired || u.retired:
				return false
			case !supersedes(u, d):
				return false
			// RFC 5280 5.2.5: without an issuing distribution point a list is
			// about all the issuer's certificates.
			case u.x.idp != nil && !bytes.Equal(u.x.idpRaw, d.x.idpRaw):
				return false
			case u.covered&pkix.FlagCertificateHold == 0 || d.covered&^u.covered != 0:
				return false
			}
			return current(u) && speaksOf(u.list.ThisUpdate, u.x.keptFrom, cert.NotAfter) &&
				bytes.Equal(u.key, d.key) && e.memo.sameName(u.list.Issuer, d.list.Issuer) &&
				ends(u.list.ThisUpdate, d.heldSince)
		})
		if i < 0 {
			return false
		}
		v.used(complete[i])
		v.note("a later CRL shows that a hold is over")
		return true
	}
	// What a delta list revokes counts whether or not it can be combined with
	// a complete list: RFC 5280 5.2.4 limits combining, which is what lifting a
	// hold and showing a certificate unrevoked rest on.
	for _, d := range deltas {
		if d.entry != nil && !lifted(d) && !record(d.entry, current(d)) {
			v.used(d)
		}
	}
	for _, u := range complete {
		covered, entry := u.covered, u.entry
		fresh := current(u)
		// RFC 5280 5.2.4: a delta list applies to a complete list of the same
		// issuer and scope that is at least as new as its base.
		var applied []usableCRL
		for _, d := range deltas {
			if !sameScope(u, d) ||
				u.x.number == nil || u.x.number.Cmp(d.x.base) < 0 || !current(d) {
				continue
			}
			change := d.entry
			if change == nil {
				continue
			}
			applied = append(applied, d)
			// RFC 5280 5.3.1: only a hold can be lifted, and not by the
			// certificate it is on.
			// Only a delta issued after the complete list says anything it
			// does not: an older one must not undo a later hold.
			if reason, has, _ := change.Reason(); has && reason.String() == "removeFromCRL" && entry != nil && !d.self && !d.revokeOnly && newer(d, u) {
				if u.held && ends(d.list.ThisUpdate, u.heldSince) {
					entry = nil
				}
			}
		}
		// A list whose hold is over does not itself show the certificate good.
		if entry != nil && lifted(u) {
			continue
		}
		if entry != nil && !record(entry, fresh) {
			v.used(u)
			continue
		}
		switch {
		case !fresh:
			v.note("a CRL is not current")
		case !u.revokeOnly && (!u.self || delegatesToItself(n)) && v.covers(u.list.ThisUpdate) && speaksOf(u.list.ThisUpdate, u.x.keptFrom, cert.NotAfter):
			if covered&^v.reasons != 0 {
				v.used(u)
				for _, d := range applied {
					v.used(d)
				}
			}
			v.reasons |= covered
		}
	}
}

// sameScope reports whether two lists have one issuer and one scope.
func sameScope(a, b usableCRL) bool {
	return a.list.Issuer.Match(b.list.Issuer) && bytes.Equal(a.x.idpRaw, b.x.idpRaw)
}

// supersedes reports whether a was issued after b, by thisUpdate, and by number
// where both have one.
func supersedes(a, b usableCRL) bool {
	return a.list.ThisUpdate.After(b.list.ThisUpdate) &&
		(a.x.number == nil || b.x.number == nil || a.x.number.Cmp(b.x.number) > 0)
}

// newer reports whether a is numbered after b (RFC 5280 5.2.3).
func newer(a, b usableCRL) bool {
	return a.x.number != nil && b.x.number != nil && a.x.number.Cmp(b.x.number) > 0
}

// crlSignature is what is known about who signed a list.
type crlSignature struct {
	ok, self, revokeOnly bool
	signer               *pkix.Certificate
	// key is the public key that verified the list.
	key []byte
	// revokedAt is when a signer was revoked, for another reason than a
	// compromise, where what it signed before still counts.
	revokedAt time.Time
	// unread says why a list that may well be genuine could not be checked.
	unread string
}

// unchecked says why a signature that did not pass may nevertheless be genuine:
// the policy refuses it although it verifies, or its algorithm cannot be
// checked.
func unchecked(r sigResult) string {
	switch {
	case r.err == nil:
	case r.ok:
		return "the policy refuses its signature"
	case errors.Is(r.err, errs.ErrUnsupported):
		return "its signature algorithm cannot be checked"
	}
	return ""
}

// crlSigner finds who signed the list and whether that certificate may speak
// about n (RFC 5280 6.3.3 (f) and (g)).
func (e *engine) crlSigner(c *pkix.CRL, sum string, n, issuer, anchor *node, depth int) crlSignature {
	name := e.memo.name(c.Issuer)
	tried := 0
	var cycle crlSignature
	unread := ""
	// Looked up once, however many signers are tried.
	var found *bool
	listed := func() bool {
		if found == nil {
			is := e.index(c).find(c, n.cert.Issuer, n.cert.SerialNumber) != nil
			found = &is
		}
		return *found
	}
	try := func(s *node) (crlSignature, bool) {
		var none crlSignature
		if e.memo.name(s.name).id != name.id {
			return none, false
		}
		if s.cert != nil && !s.read().has(1<<6) {
			return none, false
		}
		if tried >= e.limits.MaxCandidates {
			e.limit()
			return none, false
		}
		tried++
		onPath := s.identity == issuer.identity || s.identity == anchor.identity
		// revoking reports whether the list names the certificate and its
		// signer is one an authority of the path certified, so that setting the
		// list aside may lose a revocation.
		revoking := func() bool {
			by := func(ca *node) bool { return e.certified(s, ca) }
			return s.cert != nil && listed() && (by(issuer) || by(anchor) || slices.ContainsFunc(e.cas, by))
		}
		// accepted reports the same of a signer certified by another authority,
		// which has to be validated to tell.
		accepted := func() bool {
			if s.cert == nil || s.identity == n.identity || e.inUse[s.identity] || !listed() {
				return false
			}
			r := e.authorisedSigner(s, anchor, c.ThisUpdate, depth)
			return r.ok || r.undecided
		}
		if r := e.verify("crl"+sum, s.key, c.SignatureAlgorithm, c.RawTBS, c.Signature, e.o.DataTime); r.err != nil {
			// Under any other key, anyone could have made such a list.
			if why := unchecked(r); why != "" && (onPath || revoking() || accepted()) {
				unread = cmp.Or(unread, why)
			}
			return none, false
		}
		switch {
		// The issuer and the anchor are what this path already rests on.
		case onPath:
			return crlSignature{ok: true, key: s.key.PublicKey}, true
		case s.identity == n.identity:
			return crlSignature{ok: true, self: true, signer: s.cert, key: s.key.PublicKey}, true
		case e.inUse[s.identity]:
			// Its validation is what brought us here. Another signer of this
			// list may still be able to vouch.
			e.cycles++
			cycle = crlSignature{ok: true, revokeOnly: true, signer: s.cert, key: s.key.PublicKey}
			return none, false
		}
		r := e.authorisedSigner(s, anchor, c.ThisUpdate, depth)
		switch {
		case r.undecided:
			unread = cmp.Or(unread, "whether its signer may sign it could not be decided")
		case !r.ok && revoking():
			unread = cmp.Or(unread, "its signer could not be accepted")
		}
		// A signer that is not valid at the reference time can report a
		// revocation, and shows nothing good unless a past time is asked.
		late := !e.o.PastTime && s.cert != nil && !e.inTime(s.cert, e.o.Time)
		return crlSignature{ok: true, revokeOnly: late, signer: s.cert, revokedAt: r.revokedAt, key: s.key.PublicKey}, r.ok
	}
	if by, ok := try(issuer); ok {
		return by
	}
	if by, ok := try(anchor); ok {
		return by
	}
	for _, s := range e.byName[name.key] {
		// The sender of a message chooses both the lists and the certificates.
		if !e.match() {
			break
		}
		if by, ok := try(s); ok {
			return by
		}
	}
	cycle.unread = unread
	return cycle
}

// signerResult is whether a separate signer of revocation data was accepted,
// and when not, whether that could not be decided.
type signerResult struct {
	ok, undecided bool
	revokedAt     time.Time
}

// certified reports whether by signed the certificate of s, or may have: a
// signature the policy refuses or that cannot be checked counts.
func (e *engine) certified(s, by *node) bool {
	r := e.certSignature(s, by)
	return r.ok || unchecked(r) != ""
}

// authorisedSigner validates a separate signer of revocation data up to the
// anchor of the path it speaks about. The signer must have been valid when it
// signed, at signed: it may be newer than the reference time, or have expired
// before it.
func (e *engine) authorisedSigner(s, anchor *node, signed time.Time, depth int) signerResult {
	var r signerResult
	if s.cert == nil || !e.inTime(s.cert, signed) {
		return r
	}
	key := s.id + anchor.id
	if r, done := e.signerOK[key]; done {
		return r
	}
	if depth >= maxNestedSigners || e.work().signers >= e.limits.MaxSigners {
		e.limit()
		return r
	}
	e.work().signers++
	cycles, limits := e.cycles, e.limitCount
	if e.inUse == nil {
		e.inUse = map[string]bool{}
	}
	e.inUse[s.identity] = true
	found := e.build(s, request{anchors: []*node{anchor}, nested: true, depth: depth + 1})
	delete(e.inUse, s.identity)
	if best := found.best; best != nil {
		r.ok = best.verdict() == Valid
		r.undecided = best.verdict() == Indeterminate
		r.revokedAt = best.signerRevokedAt
	}
	// A refusal that met a signer already being validated holds only here, and
	// one that met a limit is asked again, so that it is seen to be one.
	if r.ok || cycles == e.cycles && limits == e.limitCount {
		if e.signerOK == nil {
			e.signerOK = map[string]signerResult{}
		}
		e.signerOK[key] = r
	}
	return r
}

// about returns what the response says about cert, issued by the holder of
// by's key, and whether it has an answer for the serial number that names its
// issuer with a hash this module does not know.
func about(r *pkix.OCSPBasicResponse, cert, by *pkix.Certificate) (mine []pkix.OCSPSingleResponse, unknownHash bool) {
	for _, s := range r.Responses {
		if s.CertID.SerialNumber == nil || s.CertID.SerialNumber.Cmp(cert.SerialNumber) != 0 {
			continue
		}
		switch {
		case s.CertID.Hash() == 0:
			unknownHash = true
		case s.CertID.Matches(cert, by):
			mine = append(mine, s)
		}
	}
	return mine, unknownHash
}

// ocspFresh reports whether an answer may be relied on. expired is whether its
// signer is no longer valid.
func (e *engine) ocspFresh(s pkix.OCSPSingleResponse, expired bool) bool {
	current := e.o.DataTime.Sub(s.ThisUpdate) <= e.o.OCSPMaxAge
	if !s.NextUpdate.IsZero() {
		current = !e.o.DataTime.After(s.NextUpdate.Add(e.o.ClockSkew))
	}
	return e.fresh(current && !expired, s.ThisUpdate)
}

func saysRevoked(s pkix.OCSPSingleResponse) bool { return s.Status == pkix.OCSPRevoked }

// staleHold is when the newest OCSP answer was issued that puts the certificate
// on hold, is signed by one who may answer and is not current. It revokes
// nothing, but a release issued before it is not the last word. The status of a
// delegated responder is not asked: that would go round, and could only keep a
// hold.
func (e *engine) staleHold(v *evidence, n, issuer *node) (last time.Time) {
	outside := e.source
	defer func() { e.source = outside }()
	for source, responses := range [2][]*pkix.OCSPBasicResponse{e.o.OCSP, e.o.EmbeddedOCSP} {
		e.source = outside | source
		for _, r := range responses {
			if r == nil {
				continue
			}
			mine, _ := about(r, n.cert, issuer.certificate())
			holds := slices.DeleteFunc(mine, func(s pkix.OCSPSingleResponse) bool {
				return !saysRevoked(s) || permanent(s.Reason, s.HasReason) || !s.ThisUpdate.After(last)
			})
			if len(holds) == 0 {
				continue
			}
			before := e.limitCount
			signer := e.ocspSigner(nil, r, n, issuer, nil, 0)
			if !signer.ok {
				v.limited = v.limited || e.limitCount != before
				continue
			}
			for _, s := range holds {
				if !e.ocspFresh(s, e.expired(signer.responder)) && s.ThisUpdate.After(last) {
					last = s.ThisUpdate
				}
			}
		}
	}
	return last
}

// directAnswers reads what the issuer, or a responder the caller trusts, says
// about the certificate of a delegated responder. Nothing else is asked: it
// would go round.
func (e *engine) directAnswers(v *evidence, s, issuer *node) {
	by := issuer.certificate()
	outside := e.source
	for source, responses := range [2][]*pkix.OCSPBasicResponse{e.o.OCSP, e.o.EmbeddedOCSP} {
		e.source = outside | source
		for _, r := range responses {
			if r == nil {
				continue
			}
			if !e.match() {
				v.limited = true
				break
			}
			mine, unknownHash := about(r, s.cert, by)
			if len(mine) == 0 && !unknownHash {
				continue
			}
			sum := e.memo.digest(crypto.SHA256, r.Raw)
			unread := ""
			signed := func(name pkix.Name, key pkix.PublicKeyInfo) bool {
				if !e.memo.namesResponder(r, name, key) {
					return false
				}
				res := e.verify("ocsp"+sum, key, r.SignatureAlgorithm, r.RawTBS, r.Signature, e.o.DataTime)
				unread = cmp.Or(unread, unchecked(res))
				return res.err == nil
			}
			before := e.limitCount
			if !signed(by.Subject, issuer.key) && !slices.ContainsFunc(e.o.TrustedResponders, func(t *pkix.Certificate) bool {
				return t != nil && signed(t.Subject, t.PublicKey)
			}) {
				// An answer that could not be checked may revoke.
				v.limited = v.limited || e.limitCount != before
				if unread != "" && (unknownHash || slices.ContainsFunc(mine, saysRevoked)) {
					v.missed("an answer about a responder was not used: " + unread)
				}
				continue
			}
			if unknownHash {
				v.missed("an answer about a responder names the issuer with an unknown hash")
			}
			for _, m := range mine {
				switch {
				case hasCritical(r.Extensions, oidOCSPNonce) || hasCritical(m.Extensions):
					v.missed("an answer about a responder has a critical extension that is not processed")
				case m.Status == pkix.OCSPRevoked:
					if e.ocspFresh(m, false) || permanent(m.Reason, m.HasReason) {
						v.revoke(m.RevokedAt, m.Reason, m.HasReason)
					}
				case m.Status == pkix.OCSPGood && e.ocspFresh(m, false):
					v.response = true
				}
			}
		}
	}
	e.source = outside
}

func (e *engine) fromOCSP(v *evidence, used *[2]int, n, issuer, anchor *node, depth int) {
	cert, by := n.cert, issuer.certificate()
	seen := map[string]bool{}
	outside := e.source
	defer func() { e.source = outside }()
	for source, responses := range [2][]*pkix.OCSPBasicResponse{e.o.OCSP, e.o.EmbeddedOCSP} {
		e.source = outside | source
		for _, r := range responses {
			if r == nil {
				continue
			}
			mine, unknownHash := about(r, cert, by)
			if len(mine) == 0 && !unknownHash {
				continue
			}
			sum := e.memo.digest(crypto.SHA256, r.Raw)
			if seen[sum] {
				continue
			}
			seen[sum] = true
			before := e.limitCount
			signer := e.ocspSigner(v, r, n, issuer, anchor, depth)
			// An answer that cannot be relied on leaves a status open when it says
			// the certificate is revoked.
			revoking := slices.ContainsFunc(mine, saysRevoked)
			reject := func(why string) {
				if revoking {
					v.missed(why)
				} else {
					v.note(why)
				}
			}
			if !signer.ok {
				switch {
				case e.limitCount != before:
					v.limited = true
				case signer.unread != "":
					v.missed("an OCSP response was not used: " + signer.unread)
				case signer.disqualified != "":
					reject("an OCSP response was not used: " + signer.disqualified)
				default:
					v.forged = v.forged || signer.forged
					v.note("an OCSP response was not used: no authorised responder verifies it")
				}
				continue
			}
			if !v.more(&used[source]) {
				break
			}
			if unknownHash {
				v.missed("an OCSP response was not used: it names the issuer with an unknown hash")
			}
			if hasCritical(r.Extensions, oidOCSPNonce) {
				v.missed("an OCSP response was not used: it has a critical extension that is not processed")
				continue
			}
			responder := signer.responder
			for _, s := range mine {
				if hasCritical(s.Extensions) {
					v.missed("an OCSP response was not used: it has a critical extension that is not processed")
					continue
				}
				// The signer must have been able to say this when it said it.
				timely := !s.ThisUpdate.After(r.ProducedAt.Add(e.o.ClockSkew))
				if responder != nil {
					timely = timely && e.inTime(responder, s.ThisUpdate) && e.inTime(responder, r.ProducedAt) &&
						(signer.revokedAt.IsZero() || signer.revokedAt.After(r.ProducedAt))
				}
				if !timely {
					const why = "an OCSP response was not used: its times are not ones its signer could have signed"
					if s.Status == pkix.OCSPRevoked {
						v.missed(why)
					} else {
						v.note(why)
					}
					continue
				}
				fresh := e.ocspFresh(s, e.expired(responder))
				// RFC 6960 4.2.2.2.1.
				if signer.self && s.Status != pkix.OCSPRevoked {
					v.note("an OCSP response was not used: its responder is the certificate asked about")
					continue
				}
				switch s.Status {
				case pkix.OCSPRevoked:
					e.judged(n, sum+string(s.CertID.Raw))
					if fresh || permanent(s.Reason, s.HasReason) {
						if v.revoke(s.RevokedAt, s.Reason, s.HasReason) {
							v.usedResponse(r, responder)
						}
					} else {
						v.note("an OCSP response that is not current puts the certificate on hold")
					}
				case pkix.OCSPGood:
					switch {
					case signer.late:
						v.note("an OCSP responder is not valid at the reference time")
					case !fresh:
						v.note("an OCSP response is not current")
					case !speaksOf(s.ThisUpdate, keptFrom(s.Extensions, oidArchiveCutoff), n.cert.NotAfter):
						// As with a list: an expired certificate may be forgotten.
						v.note("an OCSP response was made after the certificate expired")
					case v.covers(s.ThisUpdate):
						if signer.unchecked {
							v.unchecked = true
						} else {
							v.response = true
						}
						v.usedResponse(r, responder)
					}
				default:
					v.note("the OCSP responder does not know the certificate")
				}
			}
		}
	}
}

func (v *evidence) usedResponse(r *pkix.OCSPBasicResponse, responder *pkix.Certificate) {
	if !slices.Contains(v.result.OCSP, r) {
		v.result.OCSP = append(v.result.OCSP, r)
		if responder != nil {
			v.result.Signers = append(v.result.Signers, responder)
		}
	}
}

func hasCritical(x pkix.Extensions, known ...asn1.ObjectIdentifier) bool {
	return slices.ContainsFunc(x, func(e pkix.Extension) bool {
		return e.Critical && !slices.ContainsFunc(known, e.ID.Equal)
	})
}

// responderResult says who signed a response.
type responderResult struct {
	ok bool
	// responder is nil when the issuer signed.
	responder *pkix.Certificate
	// unread says why a response that may well be genuine could not be
	// checked, and disqualified why its genuine signer may not be relied on.
	unread, disqualified string
	// forged means the signature is wrong under the key of one entitled to
	// answer, as distinct from one that could not be checked.
	forged bool
	// self means the responder is the certificate asked about, and unchecked
	// that its own status is not known.
	self, unchecked bool
	// late means only a revocation is taken from the responder.
	late bool
	// revokedAt is as in crlSignature.
	revokedAt time.Time
}

// maxResponders is how many delegated responders are tried for one response.
const maxResponders = 8

// ocspSigner reports whether the response is signed by someone who may answer
// for issuer's certificates (RFC 6960 4.2.2.2): the issuer, a responder the
// caller trusts, or one the issuer delegated to. With v nil only that is asked,
// not the status of a delegated responder, and anchor is not used.
func (e *engine) ocspSigner(v *evidence, r *pkix.OCSPBasicResponse, n, issuer, anchor *node, depth int) responderResult {
	id := "ocsp" + e.memo.digest(crypto.SHA256, r.Raw)
	unread := ""
	// wrong says that the signature verify last tried could be checked and did
	// not hold; forged, that this happened under a key entitled to answer.
	wrong, forged := false, false
	verify := func(key pkix.PublicKeyInfo) bool {
		res := e.verify(id, key, r.SignatureAlgorithm, r.RawTBS, r.Signature, e.o.DataTime)
		why := unchecked(res)
		unread = cmp.Or(unread, why)
		wrong = res.err != nil && why == ""
		return res.err == nil
	}
	if e.memo.namesResponder(r, issuer.name, issuer.key) {
		if verify(issuer.key) {
			return responderResult{ok: true}
		}
		forged = wrong
	}
	// A responder must have been valid when it signed; where only what is true
	// now is asked, it must still be.
	const untimely = "its responder was not valid at the time"
	valid := func(c *pkix.Certificate) bool {
		return e.inTime(c, r.ProducedAt) && (e.historical() || e.inTime(c, e.o.DataTime))
	}
	// One that is not valid at the reference time can report a revocation, and
	// shows nothing good unless a past time is asked.
	late := func(c *pkix.Certificate) bool { return !e.o.PastTime && !e.inTime(c, e.o.Time) }
	disqualified := ""
	for _, t := range e.o.TrustedResponders {
		if t == nil || !e.memo.namesResponder(r, t.Subject, t.PublicKey) {
			continue
		}
		if !verify(t.PublicKey) {
			forged = forged || wrong && valid(t)
		} else if valid(t) {
			return responderResult{ok: true, responder: t, late: late(t), self: e.node(t).identity == n.identity}
		} else {
			disqualified = untimely
		}
	}
	var named []*node
	if r.ResponderName != nil {
		named = e.byName[e.memo.name(*r.ResponderName).key]
	}
	tried, matched := 0, 0
	seen := map[string]bool{}
	for i := range len(r.Certificates) + len(named) {
		var c *pkix.Certificate
		if i < len(r.Certificates) {
			c = r.Certificates[i]
		} else {
			c = named[i-len(r.Certificates)].cert
		}
		if !e.match() {
			break
		}
		// The cheap tests come first: the list in the response is not signed,
		// and whatever is added to it must not crowd out the responder.
		if c == nil || !e.memo.namesResponder(r, c.Subject, c.PublicKey) || !e.memo.sameName(c.Issuer, issuer.name) {
			continue
		}
		// Every response is matched against every certificate of its
		// responder's name, and the sender of a message chooses both.
		if matched >= e.limits.MaxCandidates {
			e.limit()
			break
		}
		matched++
		s := e.node(c)
		info := s.read()
		if seen[s.id] || !slices.ContainsFunc(info.eku, oidOCSPSigning.Equal) {
			continue
		}
		seen[s.id] = true
		if signed := e.certSignature(s, issuer); signed.err != nil {
			if why := unchecked(signed); why != "" && verify(s.key) {
				unread = cmp.Or(unread, why)
			}
			continue
		}
		if tried >= maxResponders {
			e.limit()
			break
		}
		tried++
		if !info.has(1) && !info.has(2) {
			continue
		}
		if !verify(s.key) {
			forged = forged || wrong && valid(c)
			continue
		}
		if !valid(c) {
			disqualified = untimely
			continue
		}
		if len(info.broken) > 0 || c.Version != 3 || hasCritical(c.Extensions, processed...) {
			unread = cmp.Or(unread, "the certificate of its responder holds something that is not processed")
			continue
		}
		result := responderResult{ok: true, responder: c, late: late(c), self: s.identity == n.identity}
		if v == nil {
			return result
		}
		// Its own status: lists, and what the issuer itself answers.
		status := &evidence{e: e, signer: true}
		if !e.inUse[s.identity] {
			var used [2]int
			if e.inUse == nil {
				e.inUse = map[string]bool{}
			}
			e.inUse[s.identity] = true
			e.fromCRLs(status, &used, s, issuer, anchor, depth+1)
			e.directAnswers(status, s, issuer)
			delete(e.inUse, s.identity)
		}
		if status.result.Status == RevocationRevoked {
			if !e.historical() || status.compromised {
				disqualified = "its responder is revoked"
				continue
			}
			result.revokedAt = status.result.At
		}
		// RFC 6960 4.2.2.2.1: with no-check the status need not be asked,
		// though what is known of it still counts.
		v.limited = v.limited || status.limited
		if status.unread != "" {
			v.missed("an OCSP responder's own status: " + status.unread)
		}
		if nocheck, err := c.Extensions.OCSPNoCheck(); err != nil || !nocheck {
			if status.result.Status != RevocationRevoked && status.reasons&allReasons != allReasons && !status.response {
				v.note("an OCSP responder's own revocation status was not checked")
				result.unchecked = true
			}
		}
		return result
	}
	return responderResult{unread: unread, disqualified: disqualified, forged: forged}
}

// CheckOCSP says what a response tells about cert, issued by issuer, judging
// the responder's authority, the signature and the freshness by the options.
// It does not build a path: the caller vouches for issuer. A nil error means
// the question could be asked; the answer may still be Unknown. A Good answer
// with ResponderUnchecked set, which is given only when Options.Revocation is
// RequireNone, comes from a responder that may itself be revoked.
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
	opts.OCSP, opts.EmbeddedOCSP = []*pkix.OCSPBasicResponse{response}, nil
	e := newEngine(opts)
	by := certNode(issuer)
	v := &evidence{e: e}
	var used [2]int
	e.want(cert)
	n := e.node(cert)
	// Lists about the certificate that the caller supplied are read too: what
	// they revoke counts, although the answer is the response's to give.
	lists := &evidence{e: e}
	e.fromCRLs(lists, new([2]int), n, by, by, 0)
	e.fromOCSP(v, &used, n, by, by, 0)
	if lists.result.Status == RevocationRevoked {
		v.revoke(lists.result.At, lists.result.Reason, lists.result.HasReason)
		v.result.CRLs, v.result.Signers = lists.result.CRLs, append(v.result.Signers, lists.result.Signers...)
	}
	v.limited = v.limited || lists.limited
	v.unread = cmp.Or(v.unread, lists.unread)
	result := v.conclude()
	if result.ResponderUnchecked && opts.Revocation != RequireNone {
		result.Status = RevocationUnknown
	}
	result.BadSignature = v.forged && result.Status == RevocationUnknown
	return result, nil
}
