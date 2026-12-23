package validate_test

import (
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
)

func TestDeltaRevocationStands(t *testing.T) {
	root := newRoot()
	leaf := endEntity(root)
	full := clean(root)
	number := crlNumber
	stale := list(root, now.Add(-day), now.Add(-time.Hour), number, pkix.ReasonKeyCompromise, now.Add(-day), leaf.c)
	crlNumber += 20
	newer := list(root, now.Add(-time.Hour), now.Add(day), number+5, pkix.ReasonKeyCompromise, now.Add(-day), leaf.c)
	o := validate.Options{Anchors: validate.Anchors(root.c), Time: now, Revocation: validate.RequireAll}
	for name, delta := range map[string]*pkix.CRL{"a delta that is not current": stale, "a delta on a newer base": newer} {
		o.CRLs = []*pkix.CRL{full, delta}
		expect(t, name, leaf.c, o, validate.Invalid, validate.RevocationRevoked)
	}
}
