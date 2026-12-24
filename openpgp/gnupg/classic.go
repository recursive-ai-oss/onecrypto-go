package gnupg

import (
	"slices"

	"recursiveai.org/go/onecrypto/openpgp"
)

// Validity is GnuPG's answer to whether a user ID belongs to a key.
type Validity uint8

// The validities.
const (
	// ValidityUnknown: no certification that counts.
	ValidityUnknown Validity = iota
	// ValidityUndefined: certified, but by nobody who is trusted.
	ValidityUndefined
	ValidityMarginal
	ValidityFull
	// ValidityUltimate: a key of the owner of the trust database.
	ValidityUltimate
	ValidityExpired
	ValidityRevoked
)

var validityNames = [...]string{"unknown", "undefined", "marginal", "full", "ultimate", "expired", "revoked"}

// String returns the lower-case name.
func (v Validity) String() string {
	if int(v) < len(validityNames) {
		return validityNames[v]
	}
	return "invalid"
}

// ClassicOptions are the parameters of GnuPG's trust model. A zero field means
// GnuPG's default, given beside it.
type ClassicOptions struct {
	// Marginals is how many marginally trusted certifiers make a user ID
	// valid. Default 3.
	Marginals int
	// Completes is how many fully trusted certifiers do. Default 1.
	Completes int
	// Depth is the most certifications between an ultimately trusted key and
	// a valid one. Default 5.
	Depth int
	// MinCertLevel leaves out certifications of a level above generic and
	// below this one. Default 2, which drops persona certifications.
	MinCertLevel int
}

func (o ClassicOptions) withDefaults() ClassicOptions {
	def := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&o.Marginals, 3)
	def(&o.Completes, 1)
	def(&o.Depth, 5)
	def(&o.MinCertLevel, 2)
	o.Depth = min(o.Depth, 255)
	return o
}

// trust levels of an introducer.
const (
	trustNone = iota
	trustPartial
	trustComplete
)

// grant is the trust a trust signature gives a key.
type grant struct {
	level     int
	allowance int // how many further steps of delegation
	edge      *Edge
}

// maxGrants bounds the different grants one key can receive.
const maxGrants = 256

type introducer struct {
	ultimate bool
	owner    int
	grants   []grant
}

// Classic computes the validity of every self-certified user ID of the network
// by GnuPG's classic trust model, from the owner trust of the keys, indexed by
// primary key fingerprint as a string of octets. The result is indexed the same
// way and then by user ID. A nil options means GnuPG's defaults.
//
// Keys with ultimate owner trust introduce others; so do fully valid keys, with
// the trust their owner trust or a trust signature gives them. Direct key
// signatures play no part. Unlike GnuPG, a revoked or expired ultimate key
// vouches for nothing.
func (n *Network) Classic(ownerTrust map[string]OwnerTrust, opts *ClassicOptions) (map[string]map[string]Validity, error) {
	var o ClassicOptions
	if opts != nil {
		o = *opts
	}
	o = o.withDefaults()
	if len(ownerTrust) > n.limits.Roots {
		return nil, limited("owner trust")
	}
	s := &scopes{limits: n.limits}
	introducers := map[string]*introducer{}
	for fp, t := range ownerTrust {
		if x := n.nodes[fp]; x != nil && x.valid() && t.Level() == TrustUltimate {
			introducers[fp] = &introducer{ultimate: true}
		}
	}
	var result map[string]map[string]Validity
	for hop := 1; hop <= o.Depth; hop++ {
		result = map[string]map[string]Validity{}
		next := map[string]*introducer{}
		changed := false
		for _, fp := range n.order {
			x := n.nodes[fp]
			states := map[string]Validity{}
			result[fp] = states
			if i := introducers[fp]; i != nil && i.ultimate {
				for id, u := range x.userIDs {
					states[id] = userValidity(x, u, ValidityUltimate)
				}
				next[fp] = i
				continue
			}
			valid := false
			for id, u := range x.userIDs {
				v := ValidityUnknown
				if x.bound(id) {
					var err error
					if v, err = count(s, x, id, introducers, o); err != nil {
						return nil, err
					}
				}
				states[id] = userValidity(x, u, v)
				valid = valid || states[id] == ValidityFull
			}
			if !valid {
				continue
			}
			i := &introducer{}
			switch ownerTrust[fp].Level() {
			case TrustFull:
				i.owner = trustComplete
			case TrustMarginal:
				i.owner = trustPartial
			}
			var err error
			if i.grants, err = grants(s, x, introducers, o); err != nil {
				return nil, err
			}
			next[fp] = i
			if old := introducers[fp]; old == nil || old.owner != i.owner || !slices.Equal(old.grants, i.grants) {
				changed = true
			}
		}
		changed = changed || len(next) != len(introducers)
		introducers = next
		if !changed && hop > 1 {
			break
		}
	}
	return result, nil
}

// userValidity overrides the computed validity of a key or user ID that has
// ended, or could not be judged.
func userValidity(x *node, u openpgp.UserIDState, computed Validity) Validity {
	switch {
	case x.revoked || u.Revoked:
		return ValidityRevoked
	// What could not be judged is neither valid nor ended.
	case x.limited || u.LimitReached:
		return ValidityUnknown
	case x.expired || u.Expired:
		return ValidityExpired
	}
	return computed
}

// eachEdge calls f for the certifications of x by introducers that are of a
// level that counts.
func eachEdge(s *scopes, x *node, introducers map[string]*introducer, o ClassicOptions, f func(*Edge, *introducer) error) error {
	for _, e := range x.in {
		if err := s.step(1); err != nil {
			return err
		}
		i := introducers[e.Issuer]
		if i == nil || e.UserID == "" || e.level != 0 && int(e.level) < o.MinCertLevel {
			continue
		}
		if err := f(e, i); err != nil {
			return err
		}
	}
	return nil
}

// trustFor is how far the introducer's certification of userID counts, and
// whether it counts at all.
func trustFor(s *scopes, i *introducer, userID string) (level int, counted bool, err error) {
	// A key that holds a trust signature is governed by it: outside its scope
	// it says nothing.
	governed, matched := false, false
	level = i.owner
	for _, g := range i.grants {
		if g.level == trustNone && len(g.edge.regex) == 0 {
			continue
		}
		governed = true
		ok, err := s.covers(g.edge, userID)
		if err != nil {
			return 0, false, err
		}
		if ok {
			matched = true
			level = max(level, g.level)
		}
	}
	return level, !governed || matched, nil
}

func count(s *scopes, x *node, userID string, introducers map[string]*introducer, o ClassicOptions) (Validity, error) {
	ultimate, complete, partial, counted := false, 0, 0, false
	err := eachEdge(s, x, introducers, o, func(e *Edge, i *introducer) error {
		if e.UserID != userID {
			return nil
		}
		if i.ultimate {
			ultimate = true
			return nil
		}
		level, ok, err := trustFor(s, i, userID)
		if err != nil || !ok {
			return err
		}
		counted = true
		switch level {
		case trustComplete:
			complete++
		case trustPartial:
			partial++
		}
		return nil
	})
	switch {
	case err != nil:
		return 0, err
	case ultimate || complete >= o.Completes || partial >= o.Marginals:
		return ValidityFull, nil
	case complete+partial > 0:
		return ValidityMarginal, nil
	case counted:
		return ValidityUndefined, nil
	}
	return ValidityUnknown, nil
}

// grants returns what trust signatures give x. Only ultimate keys and holders
// of grants with depth to spare can give one: owner trust never passes through
// a key's own trust signatures.
func grants(s *scopes, x *node, introducers map[string]*introducer, o ClassicOptions) ([]grant, error) {
	var out []grant
	err := eachEdge(s, x, introducers, o, func(e *Edge, i *introducer) error {
		if e.Depth == 0 {
			return nil
		}
		allowance := 0
		if i.ultimate {
			allowance = int(e.Depth)
		} else {
			for _, g := range i.grants {
				if g.level == trustNone || g.allowance < 2 {
					continue
				}
				ok, err := s.covers(g.edge, e.UserID)
				if err != nil {
					return err
				}
				if ok {
					allowance = max(allowance, min(int(e.Depth), g.allowance-1))
				}
			}
		}
		if allowance == 0 {
			return nil
		}
		g := grant{allowance: allowance, edge: e}
		switch {
		case e.Amount >= fullAmount:
			g.level = trustComplete
		case e.Amount >= 60:
			g.level = trustPartial
		}
		if len(out) >= maxGrants {
			return limited("trust signature")
		}
		out = append(out, g)
		return nil
	})
	return out, err
}
