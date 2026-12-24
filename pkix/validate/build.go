package validate

import (
	"bytes"
	"cmp"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"slices"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/sigcheck"
	"recursiveai.org/go/onecrypto/internal/stdpolicy"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

// node is a certificate, or a bare anchor, with what path building asks of it.
type node struct {
	cert *pkix.Certificate // nil for a name-and-key anchor
	name pkix.Name
	key  pkix.PublicKeyInfo
	id   string // hash of the certificate
	// nameKey indexes the subject; identity is the subject and key, which a
	// path holds only once.
	nameKey, identity string
	info              *certInfo // read on first use
	// prepared holds the names to constrain, as an issuer's and as the
	// target's, each read on first use.
	prepared [2][]preparedName
	// issuesWithoutCA is Anchor.IssueWithoutCA.
	issuesWithoutCA bool
	// issuer is the name key of the issuer, made on first use.
	issuer string
}

func (n *node) issuerName() string {
	if n.issuer == "" {
		n.issuer = n.cert.Issuer.MatchKey()
	}
	return n.issuer
}

func certNode(c *pkix.Certificate) *node {
	sum := sha256.Sum256(c.Raw)
	return finishNode(&node{cert: c, name: c.Subject, key: c.PublicKey, id: string(sum[:])})
}

func finishNode(n *node) *node {
	n.nameKey = n.name.MatchKey()
	sum := sha256.Sum256(n.key.PublicKey)
	n.identity = n.nameKey + string(sum[:])
	return n
}

// certificate returns something that carries the node's name and key.
func (n *node) certificate() *pkix.Certificate {
	if n.cert != nil {
		return n.cert
	}
	return &pkix.Certificate{Subject: n.name, PublicKey: n.key}
}

type sigKey struct{ signed, key, alg, params string }

// sharedSigKey also holds what a result depends on besides, as validations
// with different options may share a Budget.
type sharedSigKey struct {
	sigKey
	at     int64
	policy *policy.Policy
}

// sigResult is one checked signature: whether it is right, and what the
// caller's policy says about it.
type sigResult struct {
	ok      bool
	flagged []policy.Decision
	err     error // nil when right and allowed
}

// engine holds what a validation and the validations nested in it share.
type engine struct {
	o        Options
	limits   Limits
	anchors  []*node
	byName   map[string][]*node // intermediates by subject
	anchorBy map[string][]*node
	sigs     map[sigKey]sigResult
	issuers  map[*node][]*node // ordered candidates from the pool

	// spent counts work, separately for the caller's data and for what is
	// done on behalf of the embedded data; source says which is being read.
	spent    [2]work
	source   int
	limitHit bool
	// limitCount counts the times a limit stopped something, so that a
	// caller can tell whether one stopped it.
	limitCount int

	nameConstraints map[*pkix.NameConstraints]*preparedConstraints

	// For revocation.
	memo *memo
	// cas are the authorities of the path whose revocation is being asked.
	cas []*node
	// target is the pinned certificate being asked about, and read the data
	// about it that was read.
	target   *node
	read     map[string]bool
	nodes    map[*pkix.Certificate]*node
	crls     map[*pkix.CRL]*crlIndex
	wanted   map[string]bool // serial numbers lists are indexed by
	signerOK map[string]signerResult
	inUse    map[string]bool // identities of signers being validated
	cycles   int
}

// work is what a validation has spent of its limits.
type work struct{ steps, signatures, signers, paths, matches int }

func (e *engine) work() *work { return &e.spent[e.source] }

// permissive accepts every signature this module can check. It separates
// whether a signature is right from whether the caller's policy allows it.
var permissive = func() *policy.Policy {
	p := policy.Standard()
	p.AllowExistingMD5()
	r := p.Rules[policy.SHA1]
	r.ExistingRejectedFrom = time.Time{}
	p.Rules[policy.SHA1] = r
	p.MinRSABitsExisting = 512
	return p
}()

func newEngine(o Options) *engine {
	e := &engine{
		o: o, limits: o.Limits.withDefaults(),
	}
	if o.Budget != nil {
		e.nodes, e.memo = o.Budget.nodes, o.Budget.memo
	} else {
		e.nodes, e.memo = map[*pkix.Certificate]*node{}, newMemo()
	}
	if e.o.DataTime.IsZero() {
		e.o.DataTime = e.o.Time
	}
	if e.o.OCSPMaxAge <= 0 {
		e.o.OCSPMaxAge = 7 * 24 * time.Hour
	}
	for _, a := range o.Anchors {
		var n *node
		switch {
		case a.Certificate != nil:
			n = certNode(a.Certificate)
			n.issuesWithoutCA = a.IssueWithoutCA
			e.want(a.Certificate)
		case len(a.PublicKey.Raw) > 0:
			n = finishNode(&node{name: a.Name, key: a.PublicKey, id: "anchor" + string(a.Name.Raw) + string(a.PublicKey.Raw)})
		default:
			continue
		}
		e.anchors = append(e.anchors, n)
	}
	var seen map[string]bool
	if len(o.Intermediates) > 0 {
		e.byName = map[string][]*node{}
	}
	if len(o.Intermediates) > 1 {
		seen = map[string]bool{}
	}
	for _, c := range o.Intermediates {
		if c == nil {
			continue
		}
		e.want(c)
		n := e.node(c)
		if !seen[n.id] {
			if seen != nil {
				seen[n.id] = true
			}
			e.byName[n.nameKey] = append(e.byName[n.nameKey], n)
		}
	}
	for _, r := range slices.Concat(o.OCSP, o.EmbeddedOCSP) {
		if r != nil {
			for _, c := range r.Certificates {
				e.want(c)
			}
		}
	}
	return e
}

// node returns the node of a certificate that is not an anchor, made once.
func (e *engine) node(c *pkix.Certificate) *node {
	n, ok := e.nodes[c]
	if !ok {
		n = certNode(c)
		e.nodes[c] = n
	}
	return n
}

func (e *engine) limit() {
	e.limitHit = true
	e.limitCount++
}

// anchorsNamed returns the anchors with a name key, in the caller's order. The
// index is made when revocation data first asks for it.
func (e *engine) anchorsNamed(name string) []*node {
	if e.anchorBy == nil {
		e.anchorBy = map[string][]*node{}
		for _, n := range e.anchors {
			e.anchorBy[n.nameKey] = append(e.anchorBy[n.nameKey], n)
		}
	}
	return e.anchorBy[name]
}

// remember keeps the result of a signature check for this validation.
func (e *engine) remember(k sigKey, r sigResult) {
	if e.sigs == nil {
		e.sigs = map[sigKey]sigResult{}
	}
	e.sigs[k] = r
}

// verify checks the signature of signed under key, once per pair.
func (e *engine) verify(id string, key pkix.PublicKeyInfo, alg pkix.AlgorithmIdentifier, signed, signature []byte, at time.Time) sigResult {
	k := sigKey{id, e.memo.digest(crypto.SHA256, key.Raw), e.memo.oid(alg.Algorithm), e.memo.digest(crypto.SHA256, alg.Parameters)}
	if r, ok := e.sigs[k]; ok {
		return r
	}
	shared := sharedSigKey{k, at.Unix(), e.o.Policy}
	budget := e.o.Budget
	if budget != nil {
		if r, ok := budget.signatureCache[shared]; ok {
			e.remember(k, r)
			return r
		}
	}
	// A large key costs more to check with, and signed data is hashed, so a
	// long list costs more than one check.
	cost := checkCost(key, signature) + len(signed)>>18
	if e.work().signatures > e.limits.MaxSignatures-cost || budget != nil && budget.spent[e.source].signatures > budget.signatures-cost {
		e.limit()
		return sigResult{err: errs.New(errs.ErrLimit, "validate: too many signatures to check")}
	}
	e.work().signatures += cost
	if budget != nil {
		budget.spent[e.source].signatures += cost
	}
	p := e.o.Policy
	if p == nil {
		p = stdpolicy.Get()
	}
	info, err := key.Verify(alg, signed, signature, &pkix.VerifyOptions{Policy: p, Time: at})
	r := sigResult{ok: err == nil, err: err, flagged: info.Flagged}
	if err == nil && info.Hash == crypto.SHA1 && sunset(p, at) {
		r.err = errs.New(errs.ErrPolicy, "validate: SHA-1 signature after its cut-off for certificates")
	}
	if errors.Is(err, errs.ErrPolicy) {
		_, err := key.Verify(alg, signed, signature, &pkix.VerifyOptions{Policy: permissive, Time: at})
		r.ok = err == nil
		if err != nil {
			r.err = err
		}
	}
	e.remember(k, r)
	if budget != nil {
		budget.signatureCache[shared] = r
	}
	return r
}

// checkCost is sigcheck.Cost of a check under key, which may be in any of the
// forms of an RSA key. A signature of another length than the modulus is
// refused without the arithmetic, so a key that did not make it is cheap.
func checkCost(key pkix.PublicKeyInfo, signature []byte) int {
	switch key.KeyType() {
	case pkix.KeyRSA, pkix.KeyRSAPSS:
		// This reads all that the check itself accepts.
		if k, err := x509.ParsePKCS1PublicKey(key.PublicKey); err == nil && len(signature) == k.Size() {
			return sigcheck.Cost(k)
		}
	}
	return 1
}

// sunset reports whether SHA-1 certificate signatures have ended at at under
// p. The CA/Browser Forum ended them with 2016, well before the general
// cut-off of a policy that has one.
func sunset(p *policy.Policy, at time.Time) bool {
	r := p.Rules[policy.SHA1]
	return !r.ExistingRejectedFrom.IsZero() && !at.Before(time.Date(2017, 1, 1, 0, 0, 0, 0, time.UTC))
}

// signedBy reports whether issuer's key made the signature on child, whatever
// the policy thinks of it. A signature this module cannot check counts as
// possible, so that the path is built and reports why it fails.
func (e *engine) signedBy(child, issuer *node) bool {
	r := e.certSignature(child, issuer)
	return r.ok || errors.Is(r.err, errs.ErrUnsupported)
}

func (e *engine) certSignature(child, issuer *node) sigResult {
	c := child.cert
	return e.verify(child.id, issuer.key, c.SignatureAlgorithm, c.RawTBS, c.Signature, e.o.Time)
}

// candidates returns the intermediates named as the issuer of n, the most
// promising first (RFC 4158).
func (e *engine) candidates(n *node) []*node {
	if c, ok := e.issuers[n]; ok {
		return c
	}
	named := e.byName[n.issuerName()]
	if len(named) <= 1 {
		// Nothing to put in order.
		return slices.Clip(named)
	}
	list := slices.Clone(named)
	var want []byte
	if a, err := n.cert.Extensions.AuthorityKeyID(); err == nil && a != nil {
		want = a.KeyID
	}
	rank := func(c *node) int {
		r := 0
		info := c.read()
		if want != nil && !bytes.Equal(info.skid, want) {
			r += 4
		}
		if !info.mayIssue() {
			r += 8
		}
		if e.o.Time.Before(c.cert.NotBefore) || e.o.Time.After(c.cert.NotAfter) {
			r += 2
		}
		return r
	}
	ranks := make(map[*node]int, len(list))
	for _, c := range list {
		ranks[c] = rank(c)
	}
	slices.SortStableFunc(list, func(a, b *node) int {
		if d := cmp.Compare(ranks[a], ranks[b]); d != 0 {
			return d
		}
		if d := b.cert.NotAfter.Compare(a.cert.NotAfter); d != 0 {
			return d
		}
		return bytes.Compare(a.cert.Raw, b.cert.Raw)
	})
	if e.issuers == nil {
		e.issuers = map[*node][]*node{}
	}
	e.issuers[n] = list
	return list
}

// search is one depth-first search for a path.
type search struct {
	e       *engine
	req     request
	best    *attempt
	unchain []*node
	refused []Rejected
	seen    map[*node]bool
	// reached holds the issuers and anchors paths have been judged for, and
	// good the anchors under which the target was shown unrevoked.
	reached map[pathEnds]bool
	good    []*node
	// unread is why supplied data about the target was passed over on some
	// path, and limited that a limit did it.
	unread  string
	limited bool
}

// pathEnds is what of a path decides the revocation status of its target: the
// name and key of the issuer, and the anchor, which the signers of revocation
// data are validated to (RFC 5280 6.3.3 (f)).
type pathEnds struct{ issuer, anchor string }

func endsOf(path []*node) pathEnds { return pathEnds{path[1].identity, path[len(path)-1].id} }

// request is what one validation asks: the caller's own, or that of a signer
// of revocation data.
type request struct {
	anchors []*node
	// nested drops the requirements that are about the caller's target.
	nested bool
	depth  int
}

func (s *search) reject(c *node, why string) {
	if len(s.refused) < 64 && c.cert != nil && !s.seen[c] {
		if s.seen == nil {
			s.seen = map[*node]bool{}
		}
		s.seen[c] = true
		s.refused = append(s.refused, Rejected{c.cert, why})
	}
}

// judge validates one complete path, or returns nil when as many have been
// validated as the limits allow.
func (s *search) judge(path []*node) *attempt {
	e := s.e
	if e.work().paths >= e.limits.MaxPaths*(1+s.req.depth) {
		e.limit()
		return nil
	}
	e.work().paths++
	a := e.check(path, s.req)
	if r := a.revocation[0]; r.Unread != "" {
		s.unread, s.limited = cmp.Or(s.unread, r.Unread), s.limited || r.LimitReached
	}
	// Only settle reads these, and only where there is a second anchor.
	if len(path) > 1 && len(s.req.anchors) > 1 {
		if s.reached == nil {
			s.reached = map[pathEnds]bool{}
		}
		s.reached[endsOf(path)] = true
		if anchor := path[len(path)-1]; a.revocation[0].Status == RevocationGood && !slices.Contains(s.good, anchor) {
			s.good = append(s.good, anchor)
		}
	}
	if s.best == nil || a.better(s.best) {
		s.best = a
	}
	return a
}

// evaluate judges path and reports whether the search is over.
func (s *search) evaluate(path []*node) (done bool) {
	a := s.judge(path)
	return a == nil || a.verdict() == Valid
}

// extend grows path by an issuer of its last certificate and reports whether
// the search is over.
func (s *search) extend(path []*node) bool {
	return s.issuers(path, func(issuer *node, anchor bool) bool {
		next := append(slices.Clip(path), issuer)
		if anchor {
			return s.evaluate(next)
		}
		return s.extend(next)
	})
}

// issuers calls yield with each anchor and then each intermediate that issued
// the last certificate of path, until yield returns true. It reports whether
// yield did, or no search step was left.
func (s *search) issuers(path []*node, yield func(issuer *node, anchor bool) (stop bool)) bool {
	e := s.e
	last := path[len(path)-1]
	if b := e.o.Budget; e.work().steps >= e.limits.MaxSearchSteps || b != nil && b.spent[e.source].steps >= b.steps {
		e.limit()
		return true
	}
	e.work().steps++
	if b := e.o.Budget; b != nil {
		b.spent[e.source].steps++
	}

	found, tried := false, 0
	issuerName := last.issuerName()
	for _, a := range s.req.anchors {
		if a.nameKey != issuerName {
			continue
		}
		if tried >= e.limits.MaxCandidates {
			e.limit()
			break
		}
		tried++
		if !e.signedBy(last, a) {
			if a.cert != nil {
				s.reject(a, "its key does not verify the signature")
			}
			continue
		}
		found = true
		if len(path)+1 > e.limits.MaxPathLength {
			e.limit()
			continue
		}
		if yield(a, true) {
			return true
		}
	}
	for _, c := range e.candidates(last) {
		if slices.ContainsFunc(path, func(p *node) bool { return p.identity == c.identity }) ||
			slices.ContainsFunc(s.req.anchors, func(a *node) bool { return a.id == c.id }) {
			continue
		}
		if tried >= e.limits.MaxCandidates {
			e.limit()
			break
		}
		tried++
		if !e.signedBy(last, c) {
			s.reject(c, "its key does not verify the signature")
			continue
		}
		found = true
		if len(path)+2 > e.limits.MaxPathLength {
			e.limit()
			continue
		}
		if yield(c, false) {
			return true
		}
	}
	if !found && len(s.unchain) < 64 && !slices.Contains(s.unchain, last) {
		s.unchain = append(s.unchain, last)
	}
	return false
}

// build looks for a path from target to one of the request's anchors.
func (e *engine) build(target *node, req request) *search {
	s := &search{e: e, req: req}
	for _, a := range req.anchors {
		if a.id == target.id {
			// RFC 5280 6.1: a target that is itself trusted.
			if s.evaluate([]*node{a}) {
				return s
			}
		}
	}
	s.extend([]*node{target})
	return s
}

// open reports whether the best path is valid and does not know whether the
// target is revoked.
func (s *search) open() bool {
	return s.best != nil && s.best.verdict() == Valid && s.best.revocation[0].Status == RevocationUnknown
}

// settle looks further than the first valid path, because the signer of
// revocation data may be accepted under one anchor and not under another. It
// does so when that path leaves the status of the target unknown although data
// was supplied, or shows it unrevoked although some supplied data says it is
// revoked. Which certificates lie between the issuer and the anchor makes no
// difference to a revocation, so the graph is walked breadth first, each
// certificate once, and one path is judged for each issuer and anchor, however
// many paths there are.
//
// A status that stays unknown is held as undecided if supplied data about the
// target was not read on a path, or if a limit kept the search from finishing:
// it is then not unknown for want of data. A path that fails and shows the
// target unrevoked changes neither. A status the valid path itself shows as
// good is held in the same two cases only when some data says the target is
// revoked.
func (s *search) settle(target *node) {
	o := &s.e.o
	if s.best == nil || s.best.verdict() != Valid || len(s.req.anchors) < 2 ||
		len(o.CRLs)+len(o.OCSP)+len(o.EmbeddedCRLs)+len(o.EmbeddedOCSP) == 0 {
		return
	}
	// Without data that says so, no path can show the target revoked.
	claimed := s.e.saidRevoked(target, nil)
	done := func() bool { return s.best.targetRevoked() || !claimed && !s.open() }
	if done() {
		return
	}
	before := s.e.limitCount
	queue := [][]*node{{target}}
	queued := map[*node]bool{}
	for i := 0; i < len(queue); i++ {
		path := queue[i]
		if s.issuers(path, func(issuer *node, anchor bool) bool {
			next := append(slices.Clip(path), issuer)
			switch {
			case anchor:
				return !s.reached[endsOf(next)] && (s.judge(next) == nil || done())
			case !queued[issuer]:
				queued[issuer] = true
				queue = append(queue, next)
			}
			return false
		}) {
			break
		}
	}
	// An anchor whose shortest path shows the target unrevoked and fails for
	// another reason may have a longer one that holds.
	for i := 0; i < len(s.good) && s.open(); i++ {
		s.req.anchors = []*node{s.good[i]}
		s.extend([]*node{target})
	}
	if s.best.verdict() != Valid {
		return
	}
	cut := s.e.limitCount != before
	switch good := s.best.revocation[0].Status == RevocationGood; {
	case (!good || claimed) && s.unread != "":
		s.best.hold("revocation data was not read: "+s.unread, s.unread, s.limited || cut)
	case cut && (!good || claimed):
		const why = "a limit stopped the search for its status"
		s.best.hold(why, why, true)
	}
}

// hold leaves a valid path undecided for want of the target's status.
func (a *attempt) hold(reason, unread string, limited bool) {
	r := &a.revocation[0]
	r.Status, r.ResponderUnchecked = RevocationUnknown, false
	r.Unread, r.LimitReached = unread, limited
	a.add(RuleRevocation, Undecided, 0, "RFC 5280 6.3", reason)
	a.held = true
}

func (e *engine) run(c *pkix.Certificate) *Report {
	e.want(c)
	target := e.node(c)
	s := e.build(target, request{anchors: e.anchors})
	s.settle(target)
	r := &Report{Time: e.o.Time, Rejected: s.refused, LimitReached: e.limitHit}
	for _, n := range s.unchain {
		r.Unchained = append(r.Unchained, n.cert)
		access, err := n.cert.Extensions.AuthorityInfoAccess()
		if err != nil {
			continue
		}
		for _, a := range access {
			if a.Method.String() == "1.3.6.1.5.5.7.48.2" && a.Location.Kind == pkix.URIName && len(r.IssuerLocations) < 64 &&
				!slices.Contains(r.IssuerLocations, a.Location.Text) {
				r.IssuerLocations = append(r.IssuerLocations, a.Location.Text)
			}
		}
	}
	if a := s.best; a != nil {
		a.fill(r)
	} else {
		r.Findings = []Finding{{RulePathBuilding, Failed, -1, "no path to a trust anchor", "RFC 4158"}}
		r.ChainVerdict = Invalid
	}
	// A held path was found and checked: only its revocation status is
	// missing.
	if e.limitHit && r.Verdict != Valid && (s.best == nil || !s.best.held) {
		// "Not found" is not proof that none exists (RFC 4158 3).
		r.Findings = append(r.Findings, Finding{RuleLimit, Undecided, -1, "a work limit stopped the search", "RFC 4158 3"})
		// What is wrong with the target itself stays wrong, whatever else
		// might have been found.
		failed, chainFailed := false, false
		for _, f := range r.Findings {
			if f.onTarget() {
				failed = true
				chainFailed = chainFailed || f.Rule != RuleRevocation && !usageRule(f.Rule, f.Position)
			}
		}
		if !failed {
			r.Verdict = Indeterminate
		}
		if r.ChainVerdict != Valid && !chainFailed {
			r.ChainVerdict = Indeterminate
		}
	}
	return r
}

// attempt is one complete path with what was found about it.
type attempt struct {
	path       []*node
	findings   []Finding
	revocation []Revocation
	policies   *policyResult
	// signerRevokedAt is when the signer a nested validation is about was
	// revoked, without a compromise.
	signerRevokedAt time.Time
	// held is set by hold.
	held bool
}

func (a *attempt) add(rule Rule, outcome Outcome, position int, reference, reason string) {
	for _, f := range a.findings {
		if f.Rule == rule && f.Position == position && f.Reason == reason {
			return
		}
	}
	if len(a.findings) < 256 {
		a.findings = append(a.findings, Finding{rule, outcome, position, reason, reference})
	}
}

func (a *attempt) fail(rule Rule, position int, reference, reason string) {
	a.add(rule, Failed, position, reference, reason)
}

func usageRule(r Rule, position int) bool {
	switch r {
	case RuleHostName, RuleProfile, RuleExtKeyUsage:
		return true
	case RuleKeyUsage:
		return position == 0
	}
	return false
}

func (a *attempt) verdictOf(keep func(Finding) bool) Verdict {
	v := Valid
	for _, f := range a.findings {
		if !keep(f) {
			continue
		}
		switch f.Outcome {
		case Failed:
			return Invalid
		case Undecided:
			v = Indeterminate
		}
	}
	return v
}

func (a *attempt) verdict() Verdict { return a.verdictOf(func(Finding) bool { return true }) }

// onTarget reports whether the finding is a failure of the target itself,
// which no other path can cure.
func (f Finding) onTarget() bool {
	if f.Position != 0 || f.Outcome != Failed {
		return false
	}
	switch f.Rule {
	case RuleValidity, RuleRevocation, RuleStructure, RuleCriticalExtension, RuleHostName, RuleExtKeyUsage, RuleKeyUsage, RuleProfile:
		return true
	}
	return false
}

// rank orders attempts by how much their verdict tells: a failure of the
// target says more than a path that could not be decided.
func (a *attempt) rank() int {
	switch v := a.verdict(); {
	case v == Valid:
		return 3
	case v == Indeterminate:
		return 1
	case slices.ContainsFunc(a.findings, Finding.onTarget):
		return 2
	}
	return 0
}

func (a *attempt) better(b *attempt) bool {
	// A path on which the target is known to be revoked never gives way to one
	// that does not know better, valid or not: the revocation holds whichever
	// path let its evidence be read.
	if x, y := a.targetRevoked(), b.targetRevoked(); x != y {
		return x
	}
	if x, y := a.rank(), b.rank(); x != y {
		return x > y
	}
	// Of two valid paths, one that settles the status.
	if x, y := a.revocation[0].Status == RevocationGood, b.revocation[0].Status == RevocationGood; x != y && a.rank() == 3 {
		return x
	}
	count := func(t *attempt) (n int) {
		for _, f := range t.findings {
			if f.Outcome != Warned {
				n++
			}
		}
		return n
	}
	return count(a) < count(b)
}

// targetRevoked reports whether the target is revoked on this path.
func (a *attempt) targetRevoked() bool { return a.revocation[0].Status == RevocationRevoked }

func (a *attempt) fill(r *Report) {
	r.Findings = a.findings
	r.Verdict = a.verdict()
	r.ChainVerdict = a.verdictOf(func(f Finding) bool { return f.Rule != RuleRevocation && !usageRule(f.Rule, f.Position) })
	r.UsageVerdict = a.verdictOf(func(f Finding) bool { return usageRule(f.Rule, f.Position) })
	r.Revocation = RevocationGood
	for i, n := range a.path {
		anchor := i == len(a.path)-1
		c := Certificate{Certificate: n.cert, Anchor: anchor}
		if !anchor {
			c.Revocation = a.revocation[i]
			switch {
			case c.Revocation.Status == RevocationRevoked:
				r.Revocation = RevocationRevoked
			case c.Revocation.Status == RevocationUnknown && r.Revocation == RevocationGood:
				r.Revocation = RevocationUnknown
			}
		}
		if r.Chain == nil {
			r.Chain = make([]Certificate, 0, len(a.path))
		}
		r.Chain = append(r.Chain, c)
	}
	if len(a.path) == 1 {
		// The target is itself trusted: what was read about it is reported.
		r.Revocation = a.revocation[0].Status
		r.Chain[0].Revocation = a.revocation[0]
	}
	if a.policies != nil {
		r.Policies, r.ExplicitPolicy = a.policies.authorities, a.policies.explicit
	}
}
