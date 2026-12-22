package gnupg

import (
	"time"

	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/policy"
)

// UserIDCheck is the answer of [CheckUserID].
type UserIDCheck struct {
	// SelfSigned reports that the certificate itself binds exactly the user
	// ID asked about.
	SelfSigned bool
	// Certified reports that one of the authorities certified it.
	Certified bool
}

// UserIDOptions configures [CheckUserID]. The zero value is usable.
type UserIDOptions struct {
	// AddressOnly asks about a mail address: Certified then counts any user
	// ID of the certificate with that address.
	AddressOnly bool
	// Time is the instant judged at. Zero means now.
	Time   time.Time
	Policy *policy.Policy
	Limits TrustLimits
}

// CheckUserID asks whether userID belongs to the certificate on the word of one
// of the authorities: the certificate binds it itself, and an authority whose
// key is valid certified it, with a certification neither expired nor revoked.
func CheckUserID(cert *openpgp.Certificate, userID string, authorities openpgp.Keyring, opts *UserIDOptions) (UserIDCheck, error) {
	var o UserIDOptions
	if opts != nil {
		o = *opts
	}
	all := append(openpgp.Keyring{cert}, authorities...)
	n, err := NewNetwork(all, &NetworkOptions{Time: o.Time, Policy: o.Policy, Limits: o.Limits})
	if err != nil {
		return UserIDCheck{}, err
	}
	x := n.nodes[string(cert.Fingerprint())]
	out := UserIDCheck{SelfSigned: x.bound(userID)}
	trusted := map[string]bool{}
	for _, a := range authorities {
		trusted[string(a.Fingerprint())] = true
	}
	matches := map[string]bool{userID: !o.AddressOnly}
	if o.AddressOnly {
		for _, u := range x.users {
			if u.Email() == userID {
				matches[u.ID] = true
			}
		}
	}
	for _, e := range x.in {
		if e.UserID != "" && matches[e.UserID] && trusted[e.Issuer] {
			out.Certified = true
		}
	}
	return out, nil
}
