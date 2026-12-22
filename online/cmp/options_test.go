package cmp

import (
	"encoding/asn1"
	"testing"
)

// Each relaxation admits what it names.
func TestRelaxations(t *testing.T) {
	ra := []asn1.ObjectIdentifier{oidCMCRA}
	for name, x := range map[string]struct {
		shared bool
		sender string
		usages []asn1.ObjectIdentifier
		relax  func(*Client)
	}{
		"the strict rule":   {false, "CN=server", ra, func(*Client) {}},
		"without a role":    {false, "CN=server", nil, func(c *Client) { c.AllowSignerWithoutRole = true }},
		"signed replies":    {true, "CN=server", ra, func(c *Client) { c.AllowSignedReplies = true }},
		"another sender":    {false, "CN=other", ra, func(c *Client) { c.AllowOtherSender = true }},
		"no recipient name": {false, "CN=other", ra, func(c *Client) { c.Recipient.RDNs, c.Recipient.Raw = nil, nil }},
	} {
		c, _, held := signing(t, x.shared, x.sender, x.usages...)
		x.relax(c)
		if enrolled, revoked := both(c, held); enrolled != nil || revoked != nil {
			t.Error(name, enrolled, revoked)
		}
	}
}
