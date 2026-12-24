package validate

import (
	"testing"

	"recursiveai.org/go/onecrypto/pkix"
)

// Validations that share a Budget read a list again only for a serial number
// that it lists and that none of them has asked about.
func TestListIndexShared(t *testing.T) {
	ca, err := pkix.NewCA("Root")
	if err != nil {
		t.Fatal(err)
	}
	var certs []*pkix.Certificate
	for range 4 {
		id, err := ca.IssueSigner("someone@example.org")
		if err != nil {
			t.Fatal(err)
		}
		certs = append(certs, id.Certificate)
	}
	// The first two are revoked.
	list, err := ca.Revoke(0, certs[:2]...)
	if err != nil {
		t.Fatal(err)
	}
	budget := NewBudget(0, 0)
	ask := func(c *pkix.Certificate) *crlIndex {
		e := newEngine(Options{Budget: budget, CRLs: []*pkix.CRL{list}})
		e.want(c)
		x := e.index(list)
		if got, want := x.find(list, c.Issuer, c.SerialNumber) != nil, c == certs[0] || c == certs[1]; got != want {
			t.Error("listed:", got, "want", want)
		}
		return x
	}
	first := ask(certs[0])
	if ask(certs[2]) != first || ask(certs[0]) != first {
		t.Error("the list was read again")
	}
	second := ask(certs[1])
	if second == first {
		t.Error("an index without the entry was used")
	}
	for _, c := range certs {
		if ask(c) != second {
			t.Error("the list was read again")
		}
	}
}
