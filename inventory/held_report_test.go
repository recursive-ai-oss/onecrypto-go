package inventory

import (
	"strings"
	"testing"
	"time"
)

// The report names the date an expired signer was judged as of.
func TestReSignReportsExpiry(t *testing.T) {
	expiry, report := reSignExpired(t)
	if !strings.Contains(strings.Join(report, "\n"), "signature 1 is judged as of "+expiry.Format(time.DateOnly)) {
		t.Fatal(report)
	}
}
