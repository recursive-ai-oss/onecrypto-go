package gnupg

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/internal/stdpolicy"
	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

// TrustLimits bounds a trust computation. A zero field means the default given
// beside it. A computation that reaches a limit fails: it never answers from
// part of the data.
//
// Checks and FailedChecks bound the building of a [Network] over all its
// certificates together. A signature check counts 1; by an RSA key over 4096
// bits, or with an exponent longer than that of 65537, it counts for as much
// more as it costs. Anyone can add certifications that do not check to a
// keyring, so enough of them make building its network fail.
type TrustLimits struct {
	// Certificates is the most certificates of a network. Default 50000.
	Certificates int
	// Certifications is the most signatures examined. Default 2000000.
	Certifications int
	// Roots is the most roots or keys with owner trust. Default 10000.
	Roots int
	// Work is the most search and matching steps. Matching a regular
	// expression counts its compiled size times the length of the user ID.
	// Default 200000000.
	Work int
	// RegexLength is the longest regular expression. Default 1024.
	RegexLength int
	// Checks is the most signature checks made to build a network. A key's own
	// signatures are all counted each time it is judged, more than are
	// verified. Default 4000000.
	Checks int
	// FailedChecks is the most failed checks of certifications and their
	// revocations, counted as Checks counts them. Default 8192.
	FailedChecks int
}

func (l TrustLimits) withDefaults() TrustLimits {
	def := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&l.Certificates, 50000)
	def(&l.Certifications, 2000000)
	def(&l.Roots, 10000)
	def(&l.Work, 200000000)
	def(&l.RegexLength, 1024)
	def(&l.Checks, 4000000)
	def(&l.FailedChecks, 8192)
	return l
}

// NetworkOptions configures [NewNetwork]. The zero value is usable.
type NetworkOptions struct {
	// Time is the instant the certifications are judged at. Zero means now.
	Time time.Time
	// Policy judges algorithms and keys. Nil means policy.Standard.
	Policy *policy.Policy
	Limits TrustLimits
}

// Edge is a certification in force: issuer vouches that a user ID belongs to
// the target's key.
type Edge struct {
	// Issuer and Target are primary key fingerprints, as strings of octets.
	Issuer, Target string
	// UserID is the user ID certified, empty for a direct key signature,
	// which is about the key: it can delegate trust, but vouches for no user
	// ID of the target.
	UserID string
	// Depth above zero makes the target a trusted introducer through that
	// many steps; Amount is how far the certification is trusted, 120 being
	// fully.
	Depth, Amount uint8

	level uint8 // 0 generic to 3 positive
	regex []string
}

type node struct {
	cert    *openpgp.Certificate
	revoked bool
	expired bool
	// limited: a bound kept the key from being judged.
	limited bool
	// userIDs maps the text of each self-certified user ID to its state.
	userIDs map[string]openpgp.UserIDState
	users   []*openpgp.UserID
	in, out []*Edge
}

func (n *node) valid() bool { return !n.revoked && !n.expired && !n.limited }

func (n *node) bound(userID string) bool { return n.valid() && n.userIDs[userID].Signature != nil }

// Network is the certifications among a set of certificates at one instant. It
// does not change once built and may be used concurrently.
type Network struct {
	nodes  map[string]*node
	order  []string
	limits TrustLimits
}

// Certifications returns every certification in force between two different
// certificates, ordered by issuer, target and user ID.
func (n *Network) Certifications() []Edge {
	var out []Edge
	for _, fp := range n.order {
		for _, e := range n.nodes[fp].out {
			out = append(out, *e)
		}
	}
	slices.SortStableFunc(out, func(a, b Edge) int {
		return cmp.Or(cmp.Compare(a.Issuer, b.Issuer), cmp.Compare(a.Target, b.Target), cmp.Compare(a.UserID, b.UserID))
	})
	return out
}

// maxGroupChecks bounds the signatures verified among those one issuer made
// about one user ID.
const maxGroupChecks = 32

// maxUserIDs bounds the user IDs of one certificate that are looked at.
const maxUserIDs = 1024

// maxCopies bounds the further copies of certificates merged into one network.
const maxCopies = 1024

// maxStates bounds the instants at which one issuer's key is judged.
const maxStates = 256

// NewNetwork gathers the certifications among the certificates. Copies of one
// certificate are merged. A certification counts only if it verifies, is the
// newest its issuer made by then, has neither expired nor been revoked, was
// made and is judged while the issuer's key was valid, and is about a user ID
// the target itself certifies. Certificates are not changed.
func NewNetwork(certs openpgp.Keyring, opts *NetworkOptions) (*Network, error) {
	var o NetworkOptions
	if opts != nil {
		o = *opts
	}
	if o.Policy == nil {
		o.Policy = stdpolicy.Get()
	}
	if o.Time.IsZero() {
		o.Time = time.Now()
	}
	n := &Network{nodes: map[string]*node{}, limits: o.Limits.withDefaults()}
	if len(certs) > n.limits.Certificates {
		return nil, limited("certificate")
	}
	byFingerprint := map[string]*openpgp.Certificate{}
	copied := map[string]bool{}
	copies := 0
	for _, c := range certs {
		fp := string(c.Fingerprint())
		have := byFingerprint[fp]
		if have == nil {
			byFingerprint[fp] = c
			n.order = append(n.order, fp)
			continue
		}
		if copies++; copies > maxCopies {
			return nil, limited("certificate copy")
		}
		if !copied[fp] {
			p, err := have.WithoutSecretsWithLocal()
			if err != nil {
				return nil, err
			}
			have, byFingerprint[fp], copied[fp] = p, p, true
		}
		if err := have.Merge(c); err != nil {
			return nil, err
		}
	}
	slices.Sort(n.order)
	b := &builder{n: n, o: o, certs: byFingerprint, validAt: map[validKey]bool{}, boundaries: map[string][]int64{}, states: map[string]int{},
		meter: meter{checks: n.limits.Checks, failures: n.limits.FailedChecks}, keyCosts: map[string]int{}, signed: map[string]int{}}
	byID := map[string][]string{} // fingerprint or key ID to fingerprints
	for _, fp := range n.order {
		c := byFingerprint[fp]
		id := c.Primary.KeyID()
		byID[fp] = []string{fp}
		byID[string(id[:])] = append(byID[string(id[:])], fp)
	}
	for _, fp := range n.order {
		c := byFingerprint[fp]
		// One judgement of the key and one of each of its user IDs.
		signed := b.signedCost(c)
		if err := b.meter.check(min(signed, maxJudgementCost) + signed); err != nil {
			return nil, err
		}
		state := c.Primary.State(o.Time, o.Policy, revokers(c, byFingerprint)...)
		x := &node{cert: c, revoked: state.Revoked, limited: state.LimitReached, userIDs: map[string]openpgp.UserIDState{}}
		x.expired = !state.Valid && !state.Revoked && !state.LimitReached
		// A user ID that appears twice is one user ID, with the signatures of
		// both: counted twice, one certifier would be two.
		for _, u := range distinctUserIDs(c) {
			s := c.UserIDState(u, o.Time, o.Policy)
			if s.Signature != nil || s.Expired || s.Revoked || s.LimitReached {
				x.userIDs[u.ID] = s
				x.users = append(x.users, u)
			}
		}
		n.nodes[fp] = x
	}
	b.byID = byID
	for _, fp := range n.order {
		x := n.nodes[fp]
		if !x.valid() {
			continue
		}
		if err := b.signatures(fp, nil, x.cert.Primary.Signatures); err != nil {
			return nil, err
		}
		for _, u := range x.users {
			if x.bound(u.ID) {
				if err := b.signatures(fp, u, u.Signatures); err != nil {
					return nil, err
				}
			}
		}
	}
	return n, nil
}

// validKey names a stretch of time over which a key's state cannot change:
// the number of instants its own signatures name that have passed.
type validKey struct {
	fingerprint string
	stretch     int
}

type builder struct {
	n       *Network
	o       NetworkOptions
	certs   map[string]*openpgp.Certificate
	byID    map[string][]string
	validAt map[validKey]bool
	// boundaries are, for each issuer, the instants at which its state may
	// change; states counts how often it was judged.
	boundaries map[string][]int64
	states     map[string]int
	examined   int
	meter      meter
	// keyCosts and signed keep, for each certificate, what one check by its
	// primary key counts, and what signedCost found.
	keyCosts, signed map[string]int
}

// issuerValid reports whether the issuer's key was valid at the instant. The
// answers are kept, since each one verifies signatures.
func (b *builder) issuerValid(fp string, at uint32) (bool, error) {
	times, ok := b.boundaries[fp]
	if !ok {
		times = boundaries(b.n.nodes[fp].cert)
		b.boundaries[fp] = times
	}
	passed, _ := slices.BinarySearch(times, int64(at)+1)
	k := validKey{fp, passed}
	v, ok := b.validAt[k]
	if !ok {
		// A key stuffed with signatures would make every certification dear.
		if b.states[fp]++; b.states[fp] > maxStates {
			return false, limited("issuer state")
		}
		if err := b.meter.check(min(b.signedCost(b.n.nodes[fp].cert), maxJudgementCost)); err != nil {
			return false, err
		}
		v = b.n.nodes[fp].cert.Primary.State(time.Unix(int64(at), 0), b.o.Policy, revokers(b.n.nodes[fp].cert, b.certs)...).Valid
		b.validAt[k] = v
	}
	return v, nil
}

// signatures adds the edges that the signatures over one user ID of the target,
// or over its key, give.
func (b *builder) signatures(target string, u *openpgp.UserID, sigs []*packet.Signature) error {
	groups := map[string][]*packet.Signature{}
	var issuers []string
	for _, s := range sigs {
		direct := s.Type == packet.SigDirectKey
		if u == nil && !direct {
			continue
		}
		if u != nil && !(s.Type >= packet.SigGenericCertification && s.Type <= packet.SigPositiveCertification) && s.Type != packet.SigCertificationRevocation {
			continue
		}
		// Every issuer named is tried: the unhashed area can be altered, and a
		// false name there must not hide a revocation.
		fps, ids := s.Issuers()
		names := append(fps, ids...)
		var candidates []string
		for _, name := range names[:min(len(names), maxIssuerNames)] {
			for _, fp := range b.byID[string(name)] {
				if fp != target && !slices.Contains(candidates, fp) {
					candidates = append(candidates, fp)
				}
			}
		}
		for _, fp := range candidates {
			if b.examined++; b.examined > b.n.limits.Certifications {
				return limited("certification")
			}
			if groups[fp] == nil {
				issuers = append(issuers, fp)
			}
			groups[fp] = append(groups[fp], s)
		}
	}
	for _, issuer := range issuers {
		e, err := b.edge(issuer, target, u, groups[issuer])
		if err != nil {
			return err
		}
		if e != nil {
			b.n.nodes[issuer].out = append(b.n.nodes[issuer].out, e)
			b.n.nodes[target].in = append(b.n.nodes[target].in, e)
		}
	}
	return nil
}

// edge returns the certification of the group that is in force, if any.
func (b *builder) edge(issuer, target string, u *openpgp.UserID, group []*packet.Signature) (*Edge, error) {
	from, to := b.n.nodes[issuer], b.n.nodes[target]
	if !from.valid() {
		return nil, nil
	}
	now := b.o.Time.Unix()
	var certs, revocations []*packet.Signature
	for _, s := range group {
		created, ok := s.CreationTime()
		switch {
		case !ok:
		case s.Type == packet.SigCertificationRevocation:
			revocations = append(revocations, s)
		case int64(created) <= now:
			certs = append(certs, s)
		}
	}
	slices.SortStableFunc(certs, func(x, y *packet.Signature) int {
		a, _ := x.CreationTime()
		c, _ := y.CreationTime()
		return cmp.Compare(c, a)
	})
	var best *packet.Signature
	for i, s := range certs {
		if i >= maxGroupChecks {
			break
		}
		if good, err := b.certification(to.cert, u, s, from.cert); err != nil {
			return nil, err
		} else if !good {
			continue
		}
		created, _ := s.CreationTime()
		ok, err := b.issuerValid(issuer, created)
		if err != nil {
			return nil, err
		}
		if ok {
			best = s
			break
		}
	}
	if best == nil {
		return nil, nil
	}
	created, _ := best.CreationTime()
	if l := best.Lifetime(); l != 0 && now >= int64(created)+int64(l) {
		return nil, nil
	}
	revocable := true
	if v, ok := best.HashedSubpacket(packet.SubRevocable); ok && len(v) == 1 && v[0] == 0 {
		revocable = false
	}
	if revocable {
		checks := 0
		for _, r := range revocations {
			if at, _ := r.CreationTime(); at < created || int64(at) > now {
				continue
			}
			// Bad revocations must not crowd out a good one.
			if checks++; checks > maxGroupChecks {
				return nil, nil
			}
			if good, err := b.certification(to.cert, u, r, from.cert); err != nil || good {
				return nil, err
			}
		}
	}
	e := &Edge{Issuer: issuer, Target: target, Amount: 120}
	if u != nil {
		e.UserID = u.ID
		e.level = uint8(best.Type - packet.SigGenericCertification)
	}
	if t, ok := best.HashedSubpacket(packet.SubTrust); ok && len(t) == 2 {
		e.Depth, e.Amount = t[0], t[1]
	}
	for _, p := range best.Hashed {
		if p.Type == packet.SubRegularExpression {
			// The expression ends with a zero octet (RFC 9580 5.2.3.22).
			e.regex = append(e.regex, strings.TrimSuffix(string(p.Data), "\x00"))
		}
	}
	return e, nil
}

// scopes matches the regular expressions of trust signatures, counting the
// work.
type scopes struct {
	limits   TrustLimits
	work     int
	compiled map[string]*Regexp
	// matched keeps each answer, so that asking again costs a step.
	matched map[scoped]bool
}

type scoped struct {
	re     *Regexp
	userID string
}

func (s *scopes) step(n int) error {
	if s.work += n; s.work > s.limits.Work {
		return limited("trust computation work")
	}
	return nil
}

// covers reports whether the edge's trust extends to the user ID. Only the
// first expression counts, and one that cannot be read covers nothing.
func (s *scopes) covers(e *Edge, userID string) (bool, error) {
	if len(e.regex) == 0 {
		return true, nil
	}
	pattern := e.regex[0]
	re, ok := s.compiled[pattern]
	if !ok {
		var err error
		if re, err = CompileRegexp(pattern, s.limits.RegexLength); err != nil {
			re = nil
		}
		if s.compiled == nil {
			s.compiled = map[string]*Regexp{}
		}
		s.compiled[pattern] = re
		cost := len(pattern)
		if re != nil {
			cost += re.size
		}
		if err := s.step(cost); err != nil {
			return false, err
		}
	}
	if re == nil {
		return false, nil
	}
	k := scoped{re, userID}
	if ok, known := s.matched[k]; known {
		// Finding it reads the whole user ID.
		return ok, s.step(1 + len(userID)/64)
	}
	// Matching may visit every instruction of the compiled expression at every
	// octet of the text. The division keeps the product from overflowing.
	if len(userID) >= (s.limits.Work-s.work)/re.size {
		return false, limited("trust computation work")
	}
	s.work += re.size * (len(userID) + 1)
	if s.matched == nil {
		s.matched = map[scoped]bool{}
	}
	ok = re.MatchString(userID)
	s.matched[k] = ok
	return ok, nil
}

// distinctUserIDs returns the user IDs of the certificate, one for each text.
func distinctUserIDs(c *openpgp.Certificate) []*openpgp.UserID {
	var out []*openpgp.UserID
	at := map[string]int{}
	for _, u := range c.UserIDs {
		if u.Attribute != nil {
			continue
		}
		if i, ok := at[u.ID]; ok {
			out[i].Signatures = append(out[i].Signatures, u.Signatures...)
		} else if len(out) < maxUserIDs {
			at[u.ID] = len(out)
			out = append(out, &openpgp.UserID{ID: u.ID, Signatures: slices.Clip(u.Signatures)})
		}
	}
	return out
}

// maxIssuerNames bounds the issuer subpackets of one signature that are
// looked up.
const maxIssuerNames = 8

// boundaries returns, sorted, the instants at which the state of the primary
// key may change: those its own signatures are made or end at.
func boundaries(c *openpgp.Certificate) []int64 {
	primary := c.Primary
	var out []int64
	collect := func(sigs []*packet.Signature) {
		for _, s := range sigs {
			own := ownSignature(primary, s)
			created, ok := s.CreationTime()
			if !own || !ok {
				continue
			}
			out = append(out, int64(created))
			if l := s.Lifetime(); l != 0 {
				out = append(out, int64(created)+int64(l))
			}
			if l := s.KeyLifetime(); l != 0 {
				out = append(out, int64(primary.Public.Created)+int64(l))
			}
		}
	}
	collect(primary.Signatures)
	for _, u := range c.UserIDs {
		collect(u.Signatures)
	}
	out = append(out, int64(primary.Public.Created))
	if days := primary.Public.ValidDays; days != 0 {
		out = append(out, int64(primary.Public.Created)+int64(days)*86400)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// revokers returns the certificates among certs that hold a key c names as a
// designated revoker (RFC 9580 5.2.3.23). Only primary keys are looked up, so
// that the cost does not grow with the size of the set. The names are taken
// from signatures not yet checked, so none is left out for their number: names
// that someone else added would crowd out the real one.
func revokers(c *openpgp.Certificate, certs map[string]*openpgp.Certificate) openpgp.Keyring {
	var out openpgp.Keyring
	found := map[*openpgp.Certificate]bool{}
	collect := func(sigs []*packet.Signature) {
		for _, s := range sigs {
			for _, p := range s.Hashed {
				if p.Type != packet.SubRevocationKey || len(p.Data) < 22 {
					continue
				}
				if r := certs[string(p.Data[2:])]; r != nil && !found[r] {
					found[r] = true
					out = append(out, r)
				}
			}
		}
	}
	collect(c.Primary.Signatures)
	for _, u := range c.UserIDs {
		collect(u.Signatures)
	}
	return out
}
