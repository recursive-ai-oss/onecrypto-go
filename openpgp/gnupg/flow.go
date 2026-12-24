package gnupg

import "slices"

// fullAmount is the trust amount at which a binding is authenticated.
const fullAmount = 120

// unlimited is the delegation allowance of a root.
const unlimited = 256

// CertificationPath is one chain of certifications from a root to a binding.
type CertificationPath struct {
	// Amount is the trust this chain carries of the total.
	Amount int
	// Certifications lead from the root's to the one about the binding.
	Certifications []Edge
}

// Authentication is the flow model's answer about one binding.
type Authentication struct {
	// Authenticated reports that Amount reaches the amount asked for.
	Authenticated bool
	// Amount is the whole trust that flows from the roots to the binding; 120
	// is full trust, and independent paths add up.
	Amount int
	// Paths are the chains that add up to Amount. A root's own user IDs
	// need none.
	Paths []CertificationPath
	// Reason says in words why the binding is not authenticated; it is empty
	// when it is.
	Reason string
}

// Authenticate asks how far the roots vouch that userID belongs to the key with
// the fingerprint target, by the flow model of the OpenPGP web of trust: a
// certification may be followed only by trust signatures with depth left and in
// scope, each carries at most its amount, and independent paths add up. The
// roots are trusted without limit. A required amount of zero means 120.
//
// Every path ends in a certification of userID itself: a direct key signature
// can make its target a trusted introducer, but vouches for none of its names.
// The scope of a trust signature limits what its target key certifies (RFC
// 9580 5.2.3.22), not the certification that carries it.
//
// The user ID must be one the target certifies itself at the network's instant;
// for any other the amount is zero.
func (n *Network) Authenticate(roots [][]byte, target []byte, userID string, required int) (Authentication, error) {
	if required <= 0 {
		required = fullAmount
	}
	var paths []CertificationPath
	answer := func(amount int, why string) (Authentication, error) {
		if amount >= required {
			why = ""
		}
		return Authentication{Authenticated: amount >= required, Amount: amount, Paths: paths, Reason: why}, nil
	}
	if len(roots) > n.limits.Roots {
		return Authentication{}, limited("root")
	}
	to := n.nodes[string(target)]
	switch {
	case to == nil:
		return answer(0, "the certificate is not among those given")
	case to.revoked:
		return answer(0, "the certificate is revoked")
	case to.limited:
		return answer(0, "the certificate could not be judged: a limit was reached")
	case to.expired:
		return answer(0, "the certificate is expired or not valid at this time")
	case to.userIDs[userID].LimitReached:
		return answer(0, "the user ID could not be judged: a limit was reached")
	case !to.bound(userID):
		return answer(0, "the certificate does not bind this user ID itself")
	}
	var starts []string
	for _, r := range roots {
		if x := n.nodes[string(r)]; x != nil && x.valid() {
			// A root vouches for its own user IDs.
			if x == to {
				return answer(fullAmount, "the certificate is a root")
			}
			starts = append(starts, string(r))
		}
	}
	s := &scopes{limits: n.limits}
	used := map[[2]string]int{}
	total := 0
	for {
		amount, path, err := n.path(s, used, starts, string(target), userID)
		if err != nil {
			return Authentication{}, err
		}
		if amount == 0 {
			switch {
			case len(starts) == 0:
				return answer(total, "no root is among the certificates and valid")
			case total == 0:
				return answer(total, "no chain of certifications leads from a root to it")
			}
			return answer(total, "the certifications carry less trust than required")
		}
		// path lists the chain from its end.
		chain := CertificationPath{Amount: amount}
		for _, e := range slices.Backward(path) {
			chain.Certifications = append(chain.Certifications, *e)
		}
		paths = append(paths, chain)
		for _, e := range path {
			used[[2]string{e.Issuer, e.Target}] += amount
		}
		total += amount
	}
}

type flowState struct {
	node      string
	allowance int
	amount    int
	edge      *Edge
	parent    *flowState
}

// path finds, among the shortest paths with capacity left, the one that carries
// the most.
func (n *Network) path(s *scopes, used map[[2]string]int, roots []string, target, userID string) (int, []*Edge, error) {
	// best is the widest allowance each node has been reached with: a later,
	// longer path is of use only if it may delegate further.
	best := map[string]int{}
	var level []*flowState
	for _, r := range roots {
		if _, ok := best[r]; !ok {
			best[r] = unlimited
			level = append(level, &flowState{node: r, allowance: unlimited, amount: fullAmount})
		}
	}
	for len(level) > 0 {
		var found *flowState
		type key struct {
			node      string
			allowance int
		}
		next := map[key]*flowState{}
		var order []key
		for _, from := range level {
			for _, e := range n.nodes[from.node].out {
				if err := s.step(1); err != nil {
					return 0, nil, err
				}
				amount := min(from.amount, int(e.Amount)-used[[2]string{e.Issuer, e.Target}])
				if amount <= 0 {
					continue
				}
				// Only a certification of the user ID vouches for the name. A
				// direct key signature is about the key (RFC 9580 5.2.1.10) and
				// serves delegation only. The certification's own expression does
				// not apply to it: it limits what the target key signs (5.2.3.22).
				if e.Target == target && e.UserID == userID {
					if found == nil || amount > found.amount {
						found = &flowState{amount: amount, edge: e, parent: from}
					}
					continue
				}
				if e.Depth == 0 || from.allowance == 0 || e.Target == target {
					continue
				}
				allowance := min(from.allowance-1, int(e.Depth)-1)
				if have, ok := best[e.Target]; ok && have >= allowance {
					continue
				}
				if ok, err := s.covers(e, userID); err != nil {
					return 0, nil, err
				} else if !ok {
					continue
				}
				k := key{e.Target, allowance}
				if old := next[k]; old == nil {
					order = append(order, k)
					next[k] = &flowState{e.Target, allowance, amount, e, from}
				} else if amount > old.amount {
					next[k] = &flowState{e.Target, allowance, amount, e, from}
				}
			}
		}
		if found != nil {
			var path []*Edge
			for x := found; x.edge != nil; x = x.parent {
				path = append(path, x.edge)
			}
			return found.amount, path, nil
		}
		level = level[:0]
		for _, k := range order {
			level = append(level, next[k])
		}
		for _, x := range level {
			if have, ok := best[x.node]; !ok || x.allowance > have {
				best[x.node] = x.allowance
			}
		}
	}
	return 0, nil, nil
}
