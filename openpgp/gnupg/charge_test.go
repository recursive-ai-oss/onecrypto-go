package gnupg

import (
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/openpgp"
)

// A remembered answer still reads the user ID to find it.
func TestRememberedAnswerCharge(t *testing.T) {
	s := &scopes{limits: TrustLimits{}.withDefaults()}
	e := &Edge{regex: []string{"a"}}
	id := strings.Repeat("b", 1<<20)
	if _, err := s.covers(e, id); err != nil {
		t.Fatal(err)
	}
	before := s.work
	if _, err := s.covers(e, id); err != nil {
		t.Fatal(err)
	}
	if got := s.work - before; got < len(id)/64 {
		t.Error("charged", got)
	}
}

// Signatures anyone can add to a user ID do not make an expired key merely
// unknown.
func TestExpiredStaysExpired(t *testing.T) {
	if v := userValidity(&node{expired: true}, openpgp.UserIDState{LimitReached: true}, ValidityUnknown); v != ValidityExpired {
		t.Error(v)
	}
}
