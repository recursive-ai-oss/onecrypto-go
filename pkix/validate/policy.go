package validate

import (
	"encoding/asn1"
	"slices"
	"strconv"
	"strings"
)

// The policy graph of RFC 9618, which replaces the policy tree of RFC 5280 6.1
// and cannot grow exponentially: each depth holds a policy at most once.

type policyNode struct {
	id       asn1.ObjectIdentifier
	expected []asn1.ObjectIdentifier
	parents  []*policyNode
}

// level maps a policy to its node at one depth.
type level map[string]*policyNode

type policyResult struct {
	authorities []asn1.ObjectIdentifier
	explicit    bool
}

type policyState struct {
	e                             *engine
	n                             int
	levels                        []level // nil once the graph is NULL
	nodes                         int
	explicit, mapping, inhibitAny int
	initial                       []asn1.ObjectIdentifier
	over                          bool
	result                        *policyResult
}

var anyKey = oidAnyPolicy.String()

// newPolicyState starts the processing of a path of n certificates below its
// anchor. first says that the one the anchor issued names policies: without
// any there the graph is NULL from the start (RFC 5280 6.1.3 (e)), and its
// root is not built.
func newPolicyState(n int, e *engine, first bool) *policyState {
	s := &policyState{e: e, n: n, explicit: n + 1, mapping: n + 1, inhibitAny: n + 1}
	if first {
		root := &policyNode{id: oidAnyPolicy, expected: []asn1.ObjectIdentifier{oidAnyPolicy}}
		s.levels = []level{{anyKey: root}}
	}
	return s
}

// apply sets the caller's inputs (RFC 5280 6.1.2 (d) to (f)).
func (s *policyState) apply(o *Options) {
	s.initial = o.InitialPolicies
	if o.ExplicitPolicy {
		s.explicit = 0
	}
	if o.InhibitPolicyMapping {
		s.mapping = 0
	}
	if o.InhibitAnyPolicy {
		s.inhibitAny = 0
	}
}

// anchor applies the policy extensions of an anchor (RFC 5937 3.2).
func (s *policyState) anchor(i *certInfo) {
	if len(i.policies) > 0 {
		s.initial = nil
		for _, p := range i.policies {
			s.initial = append(s.initial, p.ID)
		}
	}
	if i.pc != nil {
		if i.pc.RequireExplicitPolicy != nil {
			s.explicit = min(s.explicit, *i.pc.RequireExplicitPolicy)
		}
		if i.pc.InhibitPolicyMapping != nil {
			s.mapping = min(s.mapping, *i.pc.InhibitPolicyMapping)
		}
	}
	if i.inhibit != nil {
		s.inhibitAny = min(s.inhibitAny, *i.inhibit)
	}
}

// add returns the node for id at the depth being built, making it if needed.
func (s *policyState) add(l level, id asn1.ObjectIdentifier) (node *policyNode, created bool) {
	key := id.String()
	if n, ok := l[key]; ok {
		return n, false
	}
	if s.nodes >= s.e.limits.MaxPolicyNodes {
		s.over = true
		return &policyNode{}, false
	}
	s.nodes++
	n := &policyNode{id: id, expected: []asn1.ObjectIdentifier{id}}
	l[key] = n
	return n, true
}

// prune removes the nodes above the last depth that have no child.
func (s *policyState) prune() {
	for d := len(s.levels) - 1; d > 0; d-- {
		used := map[*policyNode]bool{}
		for _, c := range s.levels[d] {
			for _, p := range c.parents {
				used[p] = true
			}
		}
		for k, p := range s.levels[d-1] {
			if !used[p] {
				delete(s.levels[d-1], k)
			}
		}
	}
	if len(s.levels) > 0 && len(s.levels[len(s.levels)-1]) == 0 {
		s.levels = nil
	}
}

// certificate takes the certificate at position p through RFC 5280 6.1.3 (d)
// to (f) and, unless it is the target, 6.1.4 (a), (b) and (h) to (j).
func (s *policyState) certificate(a *attempt, p int, info *certInfo, last, selfIssued bool) {
	const ref = "RFC 5280 6.1.3"
	switch {
	case len(info.policies) == 0:
		s.levels = nil
	case s.levels != nil:
		prev := s.levels[len(s.levels)-1]
		// Which nodes of the depth above expect each policy.
		expects := map[string][]*policyNode{}
		links := 0
		for _, n := range prev {
			for _, x := range n.expected {
				if links++; links > 4*s.e.limits.MaxPolicyNodes {
					s.over = true
					break
				}
				expects[x.String()] = append(expects[x.String()], n)
			}
		}
		next := level{}
		hasAny := false
		for _, q := range info.policies {
			if q.ID.Equal(oidAnyPolicy) {
				hasAny = true
				continue
			}
			parents := expects[q.ID.String()]
			if len(parents) == 0 {
				if root, ok := prev[anyKey]; ok {
					parents = []*policyNode{root}
				}
			}
			if len(parents) > 0 {
				if n, created := s.add(next, q.ID); created {
					n.parents = parents
				}
			}
		}
		if hasAny && (s.inhibitAny > 0 || !last && selfIssued) {
			// RFC 9618 6.1.3 (d)(2): every expected policy not yet present.
			for _, n := range prev {
				for _, x := range n.expected {
					if _, done := next[x.String()]; !done {
						if child, created := s.add(next, x); created {
							child.parents = expects[x.String()]
						}
					}
				}
			}
		}
		s.levels = append(s.levels, next)
		s.prune()
	}
	if s.over {
		a.fail(RulePolicy, p, "RFC 9618", "the policy graph exceeds its limit")
		a.add(RuleLimit, Undecided, p, "RFC 9618", "the policy graph exceeds its limit")
		s.levels = nil
	}
	if s.explicit == 0 && s.levels == nil {
		a.fail(RulePolicy, p, ref+" (f)", "no valid policy, and one is required")
	}
	if last {
		return
	}

	if len(info.mappings) > 0 {
		s.mapPolicies(a, p, info)
	}
	if !selfIssued {
		s.explicit = max(s.explicit-1, 0)
		s.mapping = max(s.mapping-1, 0)
		s.inhibitAny = max(s.inhibitAny-1, 0)
	}
	if info.pc != nil {
		if v := info.pc.RequireExplicitPolicy; v != nil {
			s.explicit = min(s.explicit, *v)
		}
		if v := info.pc.InhibitPolicyMapping; v != nil {
			s.mapping = min(s.mapping, *v)
		}
	}
	if info.inhibit != nil {
		s.inhibitAny = min(s.inhibitAny, *info.inhibit)
	}
}

func (s *policyState) mapPolicies(a *attempt, p int, info *certInfo) {
	targets := map[string][]asn1.ObjectIdentifier{}
	var order []asn1.ObjectIdentifier
	for _, m := range info.mappings {
		if m.IssuerDomain.Equal(oidAnyPolicy) || m.SubjectDomain.Equal(oidAnyPolicy) {
			a.fail(RulePolicy, p, "RFC 5280 6.1.4 (a)", "anyPolicy is mapped")
			return
		}
		key := m.IssuerDomain.String()
		if targets[key] == nil {
			order = append(order, m.IssuerDomain)
		}
		targets[key] = append(targets[key], m.SubjectDomain)
	}
	if s.levels == nil {
		return
	}
	d := len(s.levels) - 1
	current := s.levels[d]
	for _, id := range order {
		key := id.String()
		if s.mapping == 0 {
			delete(current, key)
			continue
		}
		n, ok := current[key]
		if !ok {
			if _, hasAny := current[anyKey]; !hasAny || d == 0 {
				continue
			}
			var created bool
			if n, created = s.add(current, id); created {
				n.parents = []*policyNode{s.levels[d-1][anyKey]}
			}
		}
		n.expected = targets[key]
	}
	if s.mapping == 0 {
		s.prune()
	}
}

// finish is RFC 5280 6.1.5 (a), (b) and (g).
func (s *policyState) finish(a *attempt, target *certInfo) {
	s.explicit = max(s.explicit-1, 0)
	if target.pc != nil && target.pc.RequireExplicitPolicy != nil && *target.pc.RequireExplicitPolicy == 0 {
		s.explicit = 0
	}
	var authorities []asn1.ObjectIdentifier
	if s.levels != nil {
		seen := map[string]bool{}
		for d := 1; d < len(s.levels); d++ {
			for key, n := range s.levels[d] {
				fromAny := slices.ContainsFunc(n.parents, func(p *policyNode) bool { return p.id.Equal(oidAnyPolicy) })
				if key != anyKey && fromAny && !seen[key] {
					seen[key] = true
					authorities = append(authorities, n.id)
				}
			}
		}
		if _, ok := s.levels[len(s.levels)-1][anyKey]; ok {
			authorities = append(authorities, oidAnyPolicy)
		}
	}
	slices.SortFunc(authorities, compareOID)
	constrained := len(authorities) > 0
	if len(s.initial) > 0 && !slices.ContainsFunc(s.initial, oidAnyPolicy.Equal) {
		any := slices.ContainsFunc(authorities, oidAnyPolicy.Equal)
		constrained = len(authorities) > 0 && (any || slices.ContainsFunc(s.initial, func(id asn1.ObjectIdentifier) bool {
			return slices.ContainsFunc(authorities, id.Equal)
		}))
	}
	if s.explicit == 0 && !constrained {
		a.fail(RulePolicy, -1, "RFC 5280 6.1.5 (g)", "no policy acceptable to the caller, and one is required")
	}
	s.result = &policyResult{authorities: authorities, explicit: s.explicit == 0}
}

func compareOID(a, b asn1.ObjectIdentifier) int {
	// Order by the dotted form, which is how they are shown.
	return strings.Compare(oidText(a), oidText(b))
}

func oidText(o asn1.ObjectIdentifier) string {
	var b strings.Builder
	for i, v := range o {
		if i > 0 {
			b.WriteByte('.')
		}
		b.WriteString(strconv.Itoa(v))
	}
	return b.String()
}
