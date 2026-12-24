package openpgp

import (
	"bytes"
	"cmp"
	"crypto/dsa"
	"crypto/rsa"
	"errors"
	"math/big"
	"slices"
	"sync"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/sigcheck"
	"recursiveai.org/go/onecrypto/internal/stdpolicy"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

// maxSelfChecks bounds the signatures verified in search of the one in force,
// so that a certificate stuffed with bad ones costs little.
const maxSelfChecks = 32

// maxFailedChecks bounds the signatures that may fail to check in one
// judgement of the primary key, over all its lists and user IDs together. An
// honest certificate has next to none, however many user IDs it has.
const maxFailedChecks = 256

// maxJudgementCost bounds the signature checks of one judgement of a
// certificate, the primary key, its user IDs, its subkeys and its designated
// revokers together, counted as sigcheck.Cost counts them. The bounds above are
// for each list and each key, and the number of keys is the sender's choice.
const maxJudgementCost = 8192

// The reasons of KeyState that go with LimitReached.
const (
	overBudget         = "the signature check limit was reached"
	tooManyRevocations = "too many revocation signatures"
	tooManyUnsound     = "too many self-signatures that do not check"
	tooManyUserIDs     = "too many user IDs"
)

// The reasons of a key revoked by another.
const (
	byDesignatedRevoker = "revoked by a designated revoker"
	// The signature that may name it was left unread, so that whether it is a
	// designated revoker is not known.
	byGivenRevoker = "revoked by a key given as a revoker, whose designation could not be read"
)

var errOverBudget = errs.New(errs.ErrLimit, "openpgp: too many signatures to check")

// maxUserIDs bounds the user IDs looked at for the primary one.
const maxUserIDs = 128

// junkMarks are the signatures on user IDs that are known not to check. They
// are found once, so that goroutines may judge a certificate at the same time.
type junkMarks struct {
	once sync.Once
	set  map[*packet.Signature]bool
}

// The largest RSA key a judgement verifies with, and the largest exponent with
// which junk is looked for: the cost of a verification grows with the square of
// the modulus, and with the exponent.
const (
	maxJudgedRSABits     = 8192
	maxMarkedRSAExponent = 1<<17 - 1
)

// junkAmong returns the signatures in the holder's name on user IDs that do not
// check, so that judging passes over them. Anyone can append a user ID with any
// number of them to a copy, and tried in turn they would use up the judge's
// bound and leave the whole certificate unusable. Nothing is removed.
//
// Reading a certificate does none of this: the key is a stranger's, and so is
// the number of signatures. It is done when a certificate is first judged, and
// not for a key that the policy refuses or a costly RSA key, whose junk then
// counts against the judge's bounds.
func (c *Certificate) junkAmong(p *policy.Policy, now time.Time) map[*packet.Signature]bool {
	if c.junk == nil || !c.crowded() {
		return nil
	}
	pub, err := publicKey(c.Primary.Public)
	if err != nil {
		return nil
	}
	switch k := pub.(type) {
	case *dsa.PublicKey:
		if p.Check(policy.DSA, policy.UseVerify, now).Err() != nil {
			return nil
		}
	case *rsa.PublicKey:
		if k.N.BitLen() > maxJudgedRSABits || k.E > maxMarkedRSAExponent || checkKey(p, pub, policy.UseVerify, now).Err() != nil {
			return nil
		}
	default:
		if checkKey(p, pub, policy.UseVerify, now).Err() != nil {
			return nil
		}
	}
	c.junk.once.Do(c.findJunk)
	return c.junk.set
}

// crowded reports whether the user IDs carry enough signatures for junk among
// them to use up one of the judge's bounds.
func (c *Certificate) crowded() bool {
	total := 0
	for _, u := range c.UserIDs {
		if len(u.Signatures) > maxSelfChecks {
			return true
		}
		total += len(u.Signatures)
	}
	return total > maxFailedChecks
}

// findJunk fills c.junk. Past maxMergeChecks verifications, or twice as much
// in cost for a large key, the rest stay
// unmarked, and judging them fails closed. Those on keys are never marked.
func (c *Certificate) findJunk() {
	filter := newSelfFilter(c)
	most := min(maxMergeChecks, 2*maxMergeChecks/sigcheck.Cost(filter.pub))
	for _, u := range c.UserIDs {
		for _, s := range u.Signatures {
			if s.Type != packet.SigCertificationRevocation && !slices.Contains(certificationTypes, s.Type) || !filter.judge.selfSignature(s) {
				continue
			}
			if filter.checks >= most {
				return
			}
			filter.checks++
			if !filter.checksOut(s, nil, u) {
				if c.junk.set == nil {
					c.junk.set = map[*packet.Signature]bool{}
				}
				c.junk.set[s] = true
			}
		}
	}
}

// isJunk reports whether s is known not to check.
func (j *judge) isJunk(s *packet.Signature) bool {
	if !j.looked {
		j.junk, j.looked = j.cert.junkAmong(j.policy, j.now), true
	}
	return j.junk[s]
}

// signedKey writes what a signature over keys and user IDs covers: the primary
// key, then the subkey or the user ID (RFC 9580 5.2.4).
func signedKey(primary *Key, s *packet.Signature, sub *Key, user *UserID) ([]byte, error) {
	b, err := primary.Public.HashInput(nil)
	if err != nil {
		return nil, err
	}
	if sub != nil {
		return sub.Public.HashInput(b)
	}
	if user == nil {
		return b, nil
	}
	body, marker := []byte(user.ID), byte(0xb4)
	if user.Attribute != nil {
		marker = 0xd1
		if body, err = user.Attribute.AppendBody(nil); err != nil {
			return nil, err
		}
	}
	if s.Version != 3 {
		n := len(body)
		b = append(b, marker, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	return append(b, body...), nil
}

// verifyKeySignature checks one signature made by signer over keys of the
// certificate of primary. It does not judge the signer or the signature's
// lifetime.
//
// A revocation is honoured whatever its digest and critical subpackets: setting
// it aside would leave a revoked key in use.
func verifyKeySignature(signer, primary *Key, s *packet.Signature, sub *Key, user *UserID, p *policy.Policy, now time.Time) error {
	revocation := s.Type == packet.SigKeyRevocation || s.Type == packet.SigSubkeyRevocation || s.Type == packet.SigCertificationRevocation
	if !versionsMatch(signer.Public.Version, s.Version) || !revocation && !knownCritical(s) {
		return malformed("self-signature")
	}
	if !revocation {
		if _, err := judgeDigest(s, p, now); err != nil {
			return err
		}
	}
	// RFC 9980 7.2: whenever it was made.
	if s.Type == packet.SigSubkeyBinding && sub != nil && isPostQuantum(sub.Public.Algorithm) &&
		(s.Hash == packet.MD5 || s.Hash == packet.SHA1 || s.Hash == packet.RIPEMD160) {
		return errs.New(errs.ErrPolicy, "openpgp: a post-quantum subkey bound with a broken digest")
	}
	h, err := newDigest(s)
	if err != nil {
		return err
	}
	data, err := signedKey(primary, s, sub, user)
	if err != nil {
		return err
	}
	h.Write(data)
	if err := trailer(h, s, nil); err != nil {
		return err
	}
	return checkPrefixOnce(signer.memo, signer.Public, s, h.Sum(nil), p, now)
}

// judge holds what one judgement of a certificate needs.
type judge struct {
	cert   *Certificate
	at     time.Time
	now    time.Time
	policy *policy.Policy
	checks int
	// cost is what the checks made so far count against maxJudgementCost, and
	// primaryCost what one by the primary key counts, once known.
	cost, primaryCost int
	// over is set when a check did not fit in the budget while the current key
	// was judged, which is then not valid: what was left unread may revoke it.
	over bool
	// unjudged is the self-certification of the user ID last asked about that
	// would be in force, had a bound not ended the search for its revocation.
	unjudged *packet.Signature
	// given caches what givenKeys returns.
	given map[string]*Key
	// failed counts the signatures that did not check: see maxFailedChecks.
	failed int
	// junk caches junkAmong, once looked is set.
	junk   map[*packet.Signature]bool
	looked bool
	// exhausted is set when maxSelfChecks signatures were tried and none was
	// sound, or a signature was left untried for maxFailedChecks, so that what
	// the holder last said is not known.
	exhausted bool
	// revokers are the certificates that designated revokers are looked for
	// among.
	revokers Keyring
	// designated caches what designations returns.
	designated *[]designation
	// unread is set when a signature that names a designated revoker was left
	// unchecked for a bound, so that designations is not the whole list.
	unread bool
}

// charge counts one check by signer against the budget, and reports whether it
// still fits. It is asked before the signature is verified, whether or not an
// earlier result can answer, so that the outcome does not depend on what was
// judged before.
func (j *judge) charge(signer *Key) bool {
	cost := 0
	if signer == j.cert.Primary {
		cost = j.primaryCost
	}
	if cost == 0 {
		// A key that cannot be read verifies nothing.
		pub, _ := publicKey(signer.Public)
		cost = sigcheck.Cost(pub)
		if signer == j.cert.Primary {
			j.primaryCost = cost
		}
	}
	if cost > maxJudgementCost-j.cost {
		j.over = true
		return false
	}
	j.cost += cost
	return true
}

// check is verifyKeySignature within the bounds of the judgement. The caller
// asks spent first, and fails closed when it says so.
func (j *judge) check(signer *Key, s *packet.Signature, sub *Key, user *UserID) error {
	if oversized(signer.Public) {
		return unsupported("an RSA key of this size")
	}
	if !j.charge(signer) {
		return errOverBudget
	}
	err := verifyKeySignature(signer, j.cert.Primary, s, sub, user, j.policy, j.now)
	// Only these may have cost a public-key operation.
	if errors.Is(err, errs.ErrTampered) {
		j.failed++
	}
	return err
}

// spent reports whether no more signatures are to be tried, and if so notes
// that one was left.
func (j *judge) spent() bool {
	if j.failed < maxFailedChecks {
		return false
	}
	j.exhausted = true
	return true
}

func oversized(k *packet.PublicKey) bool {
	switch k.Algorithm {
	case packet.RSA, packet.RSASignOnly, packet.RSAEncryptOnly:
		return len(k.MPIs) > 0 && new(big.Int).SetBytes(k.MPIs[0].Bytes).BitLen() > maxJudgedRSABits
	}
	return false
}

// selfSignature reports whether s names the primary key, or nobody, as its
// issuer.
func (j *judge) selfSignature(s *packet.Signature) bool {
	fps, ids := s.Issuers()
	if len(fps)+len(ids) == 0 {
		return true
	}
	for _, id := range append(fps, ids...) {
		if matches(j.cert.Primary, id) {
			return true
		}
	}
	return false
}

// inForce returns the signature among sigs, of one of the types, that holds at
// j.at: the newest sound one made by then. A certificate is often signed again
// later with its older signatures dropped, so when none was made by then the
// oldest later one is used.
func (j *judge) inForce(sigs []*packet.Signature, sub *Key, user *UserID, types ...packet.SignatureType) *packet.Signature {
	var list []*packet.Signature
	for _, s := range sigs {
		if _, ok := s.CreationTime(); ok && slices.Contains(types, s.Type) && j.selfSignature(s) && !j.isJunk(s) {
			list = append(list, s)
		}
	}
	at := j.at.Unix()
	slices.SortStableFunc(list, func(a, b *packet.Signature) int {
		x, _ := a.CreationTime()
		y, _ := b.CreationTime()
		xLate, yLate := int64(x) > at, int64(y) > at
		switch {
		case xLate != yLate && xLate:
			return 1
		case xLate != yLate:
			return -1
		case xLate:
			return cmp.Compare(x, y)
		}
		return cmp.Compare(y, x)
	})
	primary := j.cert.Primary
	for _, s := range list {
		if j.spent() {
			break
		}
		if j.checks >= maxSelfChecks {
			j.exhausted = true
			break
		}
		j.checks++
		if j.check(primary, s, sub, user) == nil {
			return s
		}
	}
	return nil
}

// revocation returns "revoked" when a revocation among sigs is in force at
// j.at, tooManyRevocations when a bound ended the search before that could be
// told, and "" otherwise.
func (j *judge) revocation(sigs []*packet.Signature, sub *Key, user *UserID, typ packet.SignatureType) string {
	primary := j.cert.Primary
	checks := 0
	for _, s := range sigs {
		if s.Type != typ || !j.selfSignature(s) || j.isJunk(s) {
			continue
		}
		// RFC 9580 5.2.3.31: superseded, retired and user ID no longer valid
		// are soft; anything else holds for all time.
		if !softInForce(s, j.at) {
			continue
		}
		// Bad revocations must not crowd out a good one, so too many of them
		// count as one.
		if checks++; checks > maxSelfChecks || j.spent() {
			return tooManyRevocations
		}
		if j.check(primary, s, sub, user) == nil {
			return "revoked"
		}
	}
	return ""
}

func expired(created uint32, lifetime uint32, at time.Time) bool {
	return lifetime != 0 && at.Unix() >= int64(created)+int64(lifetime)
}

func signatureExpired(s *packet.Signature, at time.Time) bool {
	created, _ := s.CreationTime()
	return expired(created, s.Lifetime(), at)
}

// designation names a key that may revoke the certificate (RFC 9580
// 5.2.3.23).
type designation struct {
	algorithm   packet.PublicKeyAlgorithm
	fingerprint []byte
}

// maxDesignations bounds the designated revokers honoured.
const maxDesignations = 16

// designations returns the revokers named by self-signatures that check. A
// designation cannot be withdrawn, so any of them counts, in force or not.
func (j *judge) designations() []designation {
	if j.designated != nil {
		return *j.designated
	}
	var out []designation
	primary := j.cert.Primary
	checks := 0
	known := map[string]bool{}
	name := func(d designation) string { return string(byte(d.algorithm)) + string(d.fingerprint) }
	// A signature past a bound, or one that cannot be judged, is left unread,
	// and the list is then known to be partial: what it names may be a revoker
	// of this certificate.
	collect := func(sigs []*packet.Signature, user *UserID, within bool) {
		for _, s := range sigs {
			if s.Type != packet.SigDirectKey && (user == nil || !slices.Contains(certificationTypes, s.Type)) {
				continue
			}
			var named []designation
			// Only the hashed area is signed.
			for _, p := range s.Hashed {
				if n := len(p.Data); p.Type == packet.SubRevocationKey && (n == 22 || n == 34) && p.Data[0]&0x80 != 0 {
					if d := (designation{packet.PublicKeyAlgorithm(p.Data[1]), p.Data[2:]}); !known[name(d)] {
						named = append(named, d)
					}
				}
			}
			if named == nil || !j.selfSignature(s) || j.isJunk(s) {
				continue
			}
			if !within || checks >= maxSelfChecks || len(out) >= maxDesignations || j.spent() {
				j.unread = true
				continue
			}
			checks++
			switch err := j.check(primary, s, nil, user); {
			// Left for a bound, refused by the policy or not read here: what it
			// names is not known to be wrong. One that does not verify is.
			case err != nil && !errors.Is(err, errs.ErrTampered):
				j.unread = true
			case err == nil:
				for _, d := range named {
					if known[name(d)] {
						continue
					}
					if len(out) >= maxDesignations {
						j.unread = true
						break
					}
					known[name(d)] = true
					out = append(out, d)
				}
			}
		}
	}
	collect(primary.Signatures, nil, true)
	for i, u := range j.cert.UserIDs {
		collect(u.Signatures, u, i < maxUserIDs)
	}
	j.designated = &out
	return out
}

// givenKeys indexes the keys of the revokers given by fingerprint and by key
// ID. It is built once: the numbers of signatures and of keys given are both
// the sender's choice, so that neither may be searched for each of the other.
func (j *judge) givenKeys() map[string]*Key {
	if j.given != nil {
		return j.given
	}
	j.given = map[string]*Key{}
	for _, c := range j.revokers {
		for _, k := range c.Keys() {
			fp := k.Fingerprint()
			if len(fp) < 8 {
				continue
			}
			// RFC 9580 5.5.4: the key ID starts a version 6 fingerprint and ends
			// a version 4 one.
			id := fp[len(fp)-8:]
			if len(fp) == 32 {
				id = fp[:8]
			}
			for _, name := range []string{string(fp), string(id)} {
				if j.given[name] == nil {
					j.given[name] = k
				}
			}
		}
	}
	return j.given
}

// givenIssuer is the key among the revokers given that s names as its issuer.
func (j *judge) givenIssuer(s *packet.Signature) *Key {
	fps, ids := s.Issuers()
	// A key ID counts only where no fingerprint is named.
	if len(fps) > 0 {
		ids = fps
	}
	for _, id := range ids {
		if k := j.givenKeys()[string(id)]; k != nil {
			return k
		}
	}
	return nil
}

// revokerKey is the key a designation names, if its certificate was given.
func (j *judge) revokerKey(d designation) *Key {
	if k := j.givenKeys()[string(d.fingerprint)]; k != nil && k.Public.Algorithm == d.algorithm {
		return k
	}
	return nil
}

// issuedBy reports whether s names the designated key as its issuer.
func issuedBy(s *packet.Signature, fingerprint []byte) bool {
	if len(fingerprint) < 8 {
		return false
	}
	fps, ids := s.Issuers()
	if slices.ContainsFunc(fps, func(f []byte) bool { return bytes.Equal(f, fingerprint) }) {
		return true
	}
	// RFC 9580 5.5.4: the key ID starts a version 6 fingerprint and ends a
	// version 4 one.
	id := fingerprint[len(fingerprint)-8:]
	if len(fingerprint) == 32 {
		id = fingerprint[:8]
	}
	return len(fps) == 0 && slices.ContainsFunc(ids, func(i []byte) bool { return bytes.Equal(i, id) })
}

// revokedByDesignee returns, as the reason it gives, a revocation in force at
// j.at among sigs by a designated revoker, or by one that may be, and ""
// otherwise. It reports whether a bound ended the search before that could
// be told, and whether there is one that could not be checked for want of the
// revoker's certificate.
func (j *judge) revokedByDesignee(sigs []*packet.Signature, sub *Key, typ packet.SignatureType) (revoked string, limited, unchecked bool) {
	checks := 0
	for _, s := range sigs {
		if s.Type != typ || !softInForce(s, j.at) {
			continue
		}
		named := j.designations()
		// A designation may have gone unread, or the revocation untried.
		if j.spent() {
			return "", true, unchecked
		}
		matched := false
		for _, d := range named {
			if !issuedBy(s, d.fingerprint) {
				continue
			}
			matched = true
			k := j.revokerKey(d)
			if k == nil {
				unchecked = true
				continue
			}
			if checks++; checks > maxSelfChecks || j.spent() {
				return "", true, unchecked
			}
			err := j.check(k, s, sub, nil)
			if err == nil {
				return byDesignatedRevoker, false, unchecked
			}
			// A key too large, of a kind not read here or refused by the
			// policy says nothing either way.
			if errors.Is(err, errs.ErrUnsupported) || errors.Is(err, errs.ErrPolicy) {
				unchecked = true
			}
		}
		// The signature that names this issuer may be among those left unread.
		// A revocation that checks under a key given then holds, as when too
		// many were left to try; any other is reported.
		if !matched && j.unread && !j.selfSignature(s) {
			if k := j.givenIssuer(s); k != nil {
				if checks++; checks > maxSelfChecks || j.spent() {
					return "", true, unchecked
				}
				if j.check(k, s, sub, nil) == nil {
					return byGivenRevoker, false, unchecked
				}
			}
			unchecked = true
		}
	}
	return "", false, unchecked
}

// softInForce reports whether a revocation counts at the instant at: a hard
// one always does, a soft one from the time it was made (RFC 9580 5.2.3.31).
func softInForce(s *packet.Signature, at time.Time) bool {
	code := byte(0)
	if r, ok := s.HashedSubpacket(packet.SubReasonForRevocation); ok && len(r) > 0 {
		code = r[0]
	}
	soft := code == 1 || code == 3 || code == 32
	created, ok := s.CreationTime()
	return !soft || !ok || int64(created) <= at.Unix()
}

// primaryBinding is the state of the signatures that describe the primary key.
type primaryBinding struct {
	direct, user *packet.Signature
}

// flagsFrom returns the first signature that carries the subpacket.
func (b primaryBinding) from(version uint8, t packet.SubpacketType) *packet.Signature {
	list := []*packet.Signature{b.user, b.direct}
	if version >= 6 {
		list = []*packet.Signature{b.direct, b.user}
	}
	for _, s := range list {
		if s == nil {
			continue
		}
		if _, ok := s.HashedSubpacket(t); ok {
			return s
		}
	}
	return nil
}

var certificationTypes = []packet.SignatureType{
	packet.SigGenericCertification, packet.SigPersonaCertification,
	packet.SigCasualCertification, packet.SigPositiveCertification,
}

// userBinding returns the self-certification of a user ID that holds at j.at,
// or nil when it has none, or it is expired or revoked.
func (j *judge) userBinding(u *UserID) *packet.Signature {
	j.checks, j.unjudged = 0, nil
	s := j.inForce(u.Signatures, nil, u, certificationTypes...)
	if s == nil || signatureExpired(s, j.at) {
		return nil
	}
	// A certification made after a soft revocation restores the user ID.
	created, _ := s.CreationTime()
	var later []*packet.Signature
	for _, r := range u.Signatures {
		t, _ := r.CreationTime()
		code, _ := r.HashedSubpacket(packet.SubReasonForRevocation)
		soft := len(code) > 0 && (code[0] == 1 || code[0] == 3 || code[0] == 32)
		if !soft || t >= created {
			later = append(later, r)
		}
	}
	revoked := j.revocation(later, nil, u, packet.SigCertificationRevocation)
	if revoked == tooManyRevocations {
		j.unjudged = s
	}
	if revoked != "" || j.over {
		return nil
	}
	return s
}

func (j *judge) primary() (KeyState, primaryBinding) {
	var b primaryBinding
	k := j.cert.Primary
	invalid := func(reason string) (KeyState, primaryBinding) { return KeyState{Reason: reason}, b }
	limited := func(reason string) (KeyState, primaryBinding) {
		return KeyState{Reason: reason, LimitReached: true}, b
	}
	if j.at.Unix() < int64(k.Public.Created) {
		return invalid("not yet created")
	}
	if _, err := publicKey(k.Public); err != nil {
		return invalid("unsupported algorithm")
	}
	if oversized(k.Public) {
		return invalid("RSA key over 8192 bits")
	}
	j.checks, j.failed, j.exhausted, j.over = 0, 0, false, false
	// Revocations are read first, so that nothing else takes their share of the
	// budget, and count whatever the self-signatures say.
	revoked := j.revocation(k.Signatures, nil, nil, packet.SigKeyRevocation)
	j.checks = 0
	b.direct = j.inForce(k.Signatures, nil, nil, packet.SigDirectKey)
	if b.direct != nil && signatureExpired(b.direct, j.at) {
		b.direct = nil
	}
	// The primary user ID: a marked one before others, then the newest.
	var best *packet.Signature
	var rank int64 = -1
	// cut: the one that would be chosen was left unjudged. skipped: there are
	// more user IDs than are looked at.
	cut, skipped := false, false
	for i, u := range j.cert.UserIDs {
		if u.Attribute != nil {
			continue
		}
		if i >= maxUserIDs {
			skipped = skipped || len(u.Signatures) > 0
			continue
		}
		s := j.userBinding(u)
		unjudged := s == nil && j.unjudged != nil
		if unjudged {
			s = j.unjudged
		}
		if s == nil {
			continue
		}
		created, _ := s.CreationTime()
		r := int64(created)
		if p, ok := s.HashedSubpacket(packet.SubPrimaryUserID); ok && len(p) == 1 && p[0] != 0 {
			r += 1 << 33
		}
		if r > rank {
			best, rank, cut = s, r, unjudged
		}
	}
	// An older user ID must not stand in for it: it may say less about when
	// the key expires and what it may do.
	if cut {
		best = nil
	}
	b.user = best
	switch {
	case revoked == tooManyRevocations:
		return limited(tooManyRevocations)
	case revoked != "":
		state, _ := invalid(revoked)
		state.Revoked = true
		return state, b
	case j.over:
		return limited(overBudget)
	case cut:
		return limited(tooManyRevocations)
	}
	// Without the newest self-signatures an expiry or a restriction may be
	// lost, and an older one would bring the key back.
	if j.exhausted {
		return limited(tooManyUnsound)
	}
	// RFC 9580 10.1.1: a version 6 key needs a direct key signature.
	if (k.Public.Version >= 6 && b.direct == nil) || (b.direct == nil && b.user == nil) {
		// A version 4 key is bound by a user ID as well, and one may have been
		// left unjudged.
		if k.Public.Version < 6 && skipped {
			return limited(tooManyUserIDs)
		}
		return invalid("no self-signature in force")
	}
	byDesignee, cut, unchecked := j.revokedByDesignee(k.Signatures, nil, packet.SigKeyRevocation)
	switch {
	case byDesignee != "":
		state, _ := invalid(byDesignee)
		state.Revoked = true
		return state, b
	case cut:
		return limited(tooManyRevocations)
	case j.over:
		return limited(overBudget)
	}
	state := KeyState{Valid: true, Signature: b.direct, UncheckedRevocation: unchecked}
	if state.Signature == nil || (k.Public.Version < 6 && b.user != nil) {
		state.Signature = b.user
	}
	var lifetime uint32
	if s := b.from(k.Public.Version, packet.SubKeyExpirationTime); s != nil {
		lifetime = s.KeyLifetime()
	}
	if k.Public.Version == 3 && k.Public.ValidDays != 0 {
		lifetime = uint32(min(uint64(k.Public.ValidDays)*86400, 1<<32-1))
	}
	if expired(k.Public.Created, lifetime, j.at) {
		return invalid("expired")
	}
	if lifetime != 0 {
		state.Expires = time.Unix(int64(k.Public.Created)+int64(lifetime), 0).UTC()
	}
	state.Usage = usage(k, b.from(k.Public.Version, packet.SubKeyFlags))
	return state, b
}

// usage reads the key flags of s, or without any goes by the algorithm.
func usage(k *Key, s *packet.Signature) Usage {
	var u Usage
	var can Usage
	switch k.Public.Algorithm {
	case packet.RSA:
		can = UsageCertify | UsageSign | UsageEncryptCommunications | UsageEncryptStorage | UsageAuthenticate
	case packet.RSASignOnly, packet.DSA, packet.ECDSA, packet.EdDSALegacy, packet.Ed25519, packet.Ed448,
		packet.MLDSA65Ed25519, packet.MLDSA87Ed448, packet.SLHDSASHAKE128s, packet.SLHDSASHAKE128f,
		packet.SLHDSASHAKE256s:
		can = UsageCertify | UsageSign | UsageAuthenticate
	case packet.RSAEncryptOnly, packet.Elgamal, packet.ECDH, packet.X25519, packet.X448, packet.Kyber,
		packet.MLKEM768X25519, packet.MLKEM1024X448:
		can = UsageEncryptCommunications | UsageEncryptStorage
	}
	if s == nil {
		u = can &^ UsageAuthenticate
		if !k.IsPrimary() {
			u &^= UsageCertify
		}
		return u
	}
	f, _ := s.HashedSubpacket(packet.SubKeyFlags)
	if len(f) == 0 {
		return 0
	}
	for bit, v := range map[byte]Usage{0x01: UsageCertify, 0x02: UsageSign, 0x04: UsageEncryptCommunications, 0x08: UsageEncryptStorage, 0x20: UsageAuthenticate} {
		if f[0]&bit != 0 {
			u |= v
		}
	}
	return u & can
}

// backSignature checks the primary key binding that a signing subkey embeds in
// its binding, which shows that the subkey agrees to it (RFC 9580 10.1.5).
func (j *judge) backSignature(binding *packet.Signature, sub *Key) bool {
	checked := 0
	for _, area := range [][]packet.Subpacket{binding.Hashed, binding.Unhashed} {
		for _, p := range area {
			if p.Type != packet.SubEmbeddedSignature || checked >= 4 {
				continue
			}
			checked++
			v, err := packet.Decode(packet.TagSignature, p.Data, j.policy.Limits)
			s, ok := v.(*packet.Signature)
			if err != nil || !ok || s.Type != packet.SigPrimaryKeyBinding || signatureExpired(s, j.at) || !j.charge(sub) {
				continue
			}
			if verifyKeySignature(sub, j.cert.Primary, s, sub, nil, j.policy, j.now) == nil {
				return true
			}
		}
	}
	return false
}

func (j *judge) subkey(k *Key, primary KeyState) KeyState {
	invalid := func(reason string) KeyState { return KeyState{Reason: reason} }
	limited := func(reason string) KeyState { return KeyState{Reason: reason, LimitReached: true} }
	if !primary.Valid {
		return KeyState{Reason: "primary key: " + primary.Reason, Revoked: primary.Revoked, LimitReached: primary.LimitReached}
	}
	if j.at.Unix() < int64(k.Public.Created) {
		return invalid("not yet created")
	}
	j.checks, j.failed, j.over = 0, 0, false
	switch j.revocation(k.Signatures, k, nil, packet.SigSubkeyRevocation) {
	case tooManyRevocations:
		return limited(tooManyRevocations)
	case "revoked":
		return KeyState{Reason: "revoked", Revoked: true}
	}
	byDesignee, cut, unchecked := j.revokedByDesignee(k.Signatures, k, packet.SigSubkeyRevocation)
	if byDesignee != "" {
		return KeyState{Reason: byDesignee, Revoked: true}
	}
	if cut {
		return limited(tooManyRevocations)
	}
	j.checks, j.exhausted = 0, false
	s := j.inForce(k.Signatures, k, nil, packet.SigSubkeyBinding)
	if j.over {
		return limited(overBudget)
	}
	if s == nil && j.exhausted {
		return limited(tooManyUnsound)
	}
	if s == nil || signatureExpired(s, j.at) {
		return invalid("no binding in force")
	}
	if expired(k.Public.Created, s.KeyLifetime(), j.at) {
		return invalid("expired")
	}
	var flags *packet.Signature
	if _, ok := s.HashedSubpacket(packet.SubKeyFlags); ok {
		flags = s
	}
	state := KeyState{Valid: true, Signature: s, Usage: usage(k, flags), UncheckedRevocation: unchecked || primary.UncheckedRevocation}
	if l := s.KeyLifetime(); l != 0 {
		state.Expires = time.Unix(int64(k.Public.Created)+int64(l), 0).UTC()
	}
	if state.Usage&UsageSign != 0 && !j.backSignature(s, k) {
		// Without the subkey's consent it may not sign; what else it may do
		// stands.
		state.Usage &^= UsageSign
	}
	if j.over {
		return limited(overBudget)
	}
	return state
}

func (c *Certificate) judge(at, now time.Time, p *policy.Policy) *judge {
	if p == nil {
		p = stdpolicy.Get()
	}
	if now.IsZero() {
		now = time.Now()
	}
	if at.IsZero() {
		at = now
	}
	return &judge{cert: c, at: at, now: now, policy: p}
}

func (j *judge) state(k *Key) KeyState {
	primary, _ := j.primary()
	if k == j.cert.Primary {
		return primary
	}
	return j.subkey(k, primary)
}

// State judges the key at the instant at (zero means now) under the policy
// (nil means policy.Standard), checking the signatures that bind it.
//
// The work is bounded, and the key is not valid when a bound is reached, which
// KeyState.LimitReached reports: 32
// signatures tried in one list, 256 that do not check over the primary key and
// all its user IDs, and 8192 checks in all. In the last count a check by an RSA
// key over 4096 bits, or with an exponent longer than that of 65537, counts for
// as much more as it costs. No signature is verified with an RSA key of more than
// 8192 bits, whatever the policy allows, so a certificate with such a primary
// key is never valid.
//
// A certificate may name other keys that can revoke it (designated revokers).
// Their revocations count when their certificates are among revokers, and are
// otherwise reported in KeyState.UncheckedRevocation.
func (k *Key) State(at time.Time, p *policy.Policy, revokers ...*Certificate) KeyState {
	if k.cert == nil {
		return KeyState{Reason: "no certificate"}
	}
	c, err := together(k.cert, revokers)
	if err == nil && c != k.cert {
		k = c.same(k)
	}
	if err != nil || k == nil {
		return KeyState{Reason: "the copies of the certificate could not be joined"}
	}
	j := c.judge(at, at, p)
	j.revokers = revokers
	return j.state(k)
}

// SigningKey returns the key that a new signature would use at the instant at:
// the newest valid signing subkey, or the primary key if there is none. The
// error matches onecrypto.ErrPolicy when no key may sign, and
// onecrypto.ErrLimit too when keys were left unjudged for the bound on
// signature checks (see [Key.State]). An unjudged key is never used, so an
// older key that was judged in full may be returned in place of a newer one.
func (c *Certificate) SigningKey(at time.Time, p *policy.Policy, revokers ...*Certificate) (*Key, error) {
	full, err := together(c, revokers)
	if err != nil {
		return nil, err
	}
	k, err := full.signingKey(at, p, revokers)
	if err == nil && full != c {
		// The key of c, unless only another copy has it.
		if own := c.same(k); own != nil {
			k = own
		}
	}
	return k, err
}

// signingKey is SigningKey for a certificate without copies among revokers.
func (c *Certificate) signingKey(at time.Time, p *policy.Policy, revokers []*Certificate) (*Key, error) {
	j := c.judge(at, at, p)
	j.revokers = revokers
	primary, _ := j.primary()
	var best *Key
	// limited is set when a key that could sign was not judged for a bound.
	limited := primary.LimitReached
	for _, k := range c.Subkeys {
		state := j.subkey(k, primary)
		if state.Usage&UsageSign != 0 && (best == nil || k.Public.Created >= best.Public.Created) {
			best = k
		}
		limited = limited || state.LimitReached && usage(k, nil)&UsageSign != 0
	}
	if best == nil && primary.Usage&UsageSign != 0 {
		best = c.Primary
	}
	if best == nil {
		if limited {
			return nil, errs.Wrap(errs.ErrLimit, "openpgp: too many signatures to check", errNoSigningKey)
		}
		return nil, errNoSigningKey
	}
	return best, nil
}

// EncryptionKeys returns the valid encryption keys at the instant at.
// revokers are as for [Key.State]. Keys left unjudged for the bound on
// signature checks are not returned, so the list may hold only older keys, or
// none.
func (c *Certificate) EncryptionKeys(at time.Time, p *policy.Policy, revokers ...*Certificate) []*Key {
	full, err := together(c, revokers)
	if err != nil {
		return nil
	}
	keys, _, _ := full.encryptionKeys(at, p, revokers)
	if full != c {
		for i, k := range keys {
			if own := c.same(k); own != nil {
				keys[i] = own
			}
		}
	}
	return keys
}

// encryptionKeys is EncryptionKeys, also returning the keys that could encrypt
// and were left unjudged for the budget, and whether any key that could
// encrypt is not valid for a bound.
func (c *Certificate) encryptionKeys(at time.Time, p *policy.Policy, revokers []*Certificate) (out, unjudged []*Key, limited bool) {
	j := c.judge(at, at, p)
	j.revokers = revokers
	primary, _ := j.primary()
	for _, k := range c.Keys() {
		s := primary
		if k != c.Primary {
			// A primary key left unjudged leaves its subkeys so too.
			if primary.Valid {
				j.over = false
			}
			s = j.subkey(k, primary)
		}
		if s.Usage&(UsageEncryptCommunications|UsageEncryptStorage) != 0 {
			out = append(out, k)
		} else if s.LimitReached && usage(k, nil)&(UsageEncryptCommunications|UsageEncryptStorage) != 0 {
			limited = true
			if j.over {
				unjudged = append(unjudged, k)
			}
		}
	}
	return out, unjudged, limited
}
