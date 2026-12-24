package validate

import (
	"crypto"
	"crypto/sha256"
	"encoding/asn1"

	"recursiveai.org/go/onecrypto/pkix"
)

// How often a name, a key or a response is compared is a product of counts
// that whoever sends a message chooses, so each is read once, however many
// pairs it is in, and each pair is counted.

// memo holds what has been read. Parsed values are not modified while they are
// validated, so they are known by where they are.
type memo struct {
	names   map[nameRef]nameForm
	forms   map[string]nameForm
	digests map[digestRef]string
	oids    map[oidRef]string
	// lists are the revocation lists already indexed.
	lists map[*pkix.CRL]*keptIndex
}

type oidRef struct {
	first *int
	arcs  int
}

// oid is the text of an object identifier, made once.
func (m *memo) oid(id asn1.ObjectIdentifier) string {
	ref := oidRef{arcs: len(id)}
	if len(id) > 0 {
		ref.first = &id[0]
	}
	if s, ok := m.oids[ref]; ok {
		return s
	}
	if m.oids == nil {
		m.oids = map[oidRef]string{}
	}
	s := id.String()
	m.oids[ref] = s
	return s
}

type nameRef struct {
	first *pkix.RDN
	rdns  int
}

// nameForm is a name as names are compared: two match when their ids are equal.
type nameForm struct {
	key string
	id  int
}

type digestRef struct {
	first  *byte
	octets int
	hash   crypto.Hash
}

func newMemo() *memo {
	// The maps are made when first written.
	return &memo{}
}

func (m *memo) name(n pkix.Name) nameForm {
	ref := nameRef{rdns: len(n.RDNs)}
	if len(n.RDNs) > 0 {
		ref.first = &n.RDNs[0]
	}
	if f, ok := m.names[ref]; ok {
		return f
	}
	key := n.MatchKey()
	f, ok := m.forms[key]
	if !ok {
		f = nameForm{key, len(m.forms)}
		if m.forms == nil {
			m.forms = map[string]nameForm{}
		}
		m.forms[key] = f
	}
	if m.names == nil {
		m.names = map[nameRef]nameForm{}
	}
	m.names[ref] = f
	return f
}

// sameName is pkix.Name.Match, with each name read once.
func (m *memo) sameName(a, b pkix.Name) bool { return m.name(a).id == m.name(b).id }

// digest is the hash of data, computed once. h must be linked in.
func (m *memo) digest(h crypto.Hash, data []byte) string {
	ref := digestRef{octets: len(data), hash: h}
	if len(data) > 0 {
		ref.first = &data[0]
	}
	if d, ok := m.digests[ref]; ok {
		return d
	}
	var d string
	if h == crypto.SHA256 {
		sum := sha256.Sum256(data)
		d = string(sum[:])
	} else {
		w := h.New()
		w.Write(data)
		d = string(w.Sum(nil))
	}
	if m.digests == nil {
		m.digests = map[digestRef]string{}
	}
	m.digests[ref] = d
	return d
}

// namesResponder is pkix.OCSPBasicResponse.NamesResponder for the holder of a
// name and key, with each read once.
func (m *memo) namesResponder(r *pkix.OCSPBasicResponse, name pkix.Name, key pkix.PublicKeyInfo) bool {
	if r.ResponderName != nil {
		return m.sameName(*r.ResponderName, name)
	}
	// RFC 6960 4.2.1: KeyHash is the SHA-1 of the key.
	return string(r.ResponderKeyHash) == m.digest(crypto.SHA1, key.PublicKey)
}

// matchesPerStep is how many comparisons of revocation data with certificates
// each search step of the limits allows.
const matchesPerStep = 64

// match counts one such comparison and reports whether it is within the
// limits. Embedded data is counted apart, as all work is.
func (e *engine) match() bool {
	b := e.o.Budget
	if e.work().matches/matchesPerStep >= e.limits.MaxSearchSteps || b != nil && b.spent[e.source].matches/matchesPerStep >= b.steps {
		e.limit()
		return false
	}
	e.work().matches++
	if b != nil {
		b.spent[e.source].matches++
	}
	return true
}
