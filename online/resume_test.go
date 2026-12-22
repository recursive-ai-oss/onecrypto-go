package online

import (
	"crypto/tls"
	"net/http"
	"testing"
)

// A URL from untrusted data must not resume a session in which the caller's
// transport presented a client certificate.
func TestGuardedSessionsAreNotResumed(t *testing.T) {
	f := New(&Options{TLSConfig: &tls.Config{ClientSessionCache: tls.NewLRUClientSessionCache(4)}})
	if f.guarded.(*http.Transport).TLSClientConfig.ClientSessionCache != nil {
		t.Error("the guarded transport shares the session cache")
	}
	if f.trusted.(*http.Transport).TLSClientConfig.ClientSessionCache == nil {
		t.Error("the trusted transport lost the session cache")
	}
}
