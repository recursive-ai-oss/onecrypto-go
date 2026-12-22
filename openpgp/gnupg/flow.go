package gnupg

// fullAmount is the trust amount at which a binding is authenticated.
const fullAmount = 120

// unlimited is the delegation allowance of a root.
const unlimited = 256

// Authentication is the flow model's answer about one binding.
type Authentication struct {
	// Authenticated reports that Amount reaches the amount asked for.
	Authenticated bool
	// Amount is the whole trust that flows from the roots to the binding; 120
	// is full trust, and independent paths add up.
	Amount int
}

// Authenticate asks how far the roots vouch that userID belongs to the key with
// the fingerprint target, by the flow model of the OpenPGP web of trust: a
// certification may be followed only by trust signatures with depth left and in
// scope, each carries at most its amount, and independent paths add up. The
// roots are trusted without limit. A required amount of zero means 120.
//
// Every path ends in a certification of userID itself whose scope covers it: a
// direct key signature can make its target a trusted introducer, but vouches
// for none of its names.
//
// The user ID must be one the target certifies itself at the network's instant;
// for any other the amount is zero.
func (n *Network) Authenticate(roots [][]byte, target []byte, userID string, required int) (Authentication, error) {
	if required <= 0 {
		required = fullAmount
	}
	answer := func(amount int) (Authentication, error) {
		return Authentication{Authenticated: amount >= required, Amount: amount}, nil
	}
	if len(roots) > n.limits.Roots {
		return Authentication{}, limited("root")
	}
	to := n.nodes[string(target)]
	if to == nil || !to.bound(userID) {
		return answer(0)
	}
	var starts []string
	for _, r := range roots {
		if x := n.nodes[string(r)]; x != nil && x.valid() {
			// A root vouches for its own user IDs.
			if x == to {
				return answer(fullAmount)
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
			return answer(total)
		}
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
				// serves delegation only.
				if e.Target == target && e.UserID == userID {
					if ok, err := s.covers(e, userID); err != nil {
						return 0, nil, err
					} else if !ok {
						continue
					}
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
