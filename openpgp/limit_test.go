package openpgp

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/openpgp/packet"
)

// A key that is not valid only because a bound ended its judgement says so, and
// is not said to be revoked.
func TestLimitReached(t *testing.T) {
	// Made an hour ago, so that what is added a second later is in the past.
	c, err := Generate(&GenerateOptions{Version: 6, Type: Curve25519, UserIDs: []string{"a <a@example.org>"},
		Time: time.Now().Add(-time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	at := timeOf(c.Primary.Public.Created + 60)
	text := []byte("text")
	var sig bytes.Buffer
	if err := SignDetached(&sig, bytes.NewReader(text), []Signer{{Certificate: c}}, nil); err != nil {
		t.Fatal(err)
	}
	public := publicOf(t, c)
	sub := public.Subkeys[0]
	i := subkeyIndex(public, sub)
	direct, binding := c.Primary.Signatures[0], sub.Signatures[0]
	after := func(n int, extra []*packet.Framed) *Certificate {
		return parsed(t, slices.Concat(c.packets[:n], extra, c.packets[n:]))
	}

	for name, extra := range map[string][]*packet.Framed{
		"revocations":     junk(direct, packet.SigKeyRevocation, maxSelfChecks+1),
		"self-signatures": junk(direct, packet.SigDirectKey, maxSelfChecks),
	} {
		hostile := after(1, extra)
		for _, k := range hostile.Keys() {
			if s := k.State(timeOf(c.Primary.Public.Created+60), nil); s.Valid || s.Revoked || !s.LimitReached {
				t.Errorf("%s: %+v", name, s)
			}
		}
		_, err := EncryptBytes(text, Keyring{hostile}, &EncryptOptions{Time: at})
		if !errors.Is(err, onecrypto.ErrLimit) || !errors.Is(err, onecrypto.ErrPolicy) ||
			!strings.Contains(err.Error(), fmt.Sprintf("%X", c.Fingerprint())) {
			t.Error(name, "encrypting:", err)
		}
		if _, err := hostile.SigningKey(at, nil); !errors.Is(err, onecrypto.ErrLimit) {
			t.Error(name, "signing key:", err)
		}
		for _, signer := range []Signer{{Certificate: hostile}, {Certificate: hostile, Subkey: hostile.Primary}} {
			err := SignDetached(&bytes.Buffer{}, bytes.NewReader(text), []Signer{signer}, nil)
			if !errors.Is(err, onecrypto.ErrLimit) {
				t.Error(name, "signing:", err)
			}
		}
		r, err := VerifyDetached(bytes.NewReader(sig.Bytes()), bytes.NewReader(text), &VerifyOptions{Signers: Keyring{hostile}})
		if !errors.Is(err, onecrypto.ErrLimit) || r.Signatures[0].Status != StatusKeyNotValid {
			t.Error(name, "verifying:", err)
		}
	}

	// The same on the subkey alone.
	for name, extra := range map[string][]*packet.Framed{
		"subkey revocations": junk(binding, packet.SigSubkeyRevocation, maxSelfChecks+1),
		"subkey bindings":    junk(binding, packet.SigSubkeyBinding, maxSelfChecks),
	} {
		hostile := parsed(t, slices.Concat(public.packets[:i+1], extra, public.packets[i+1:]))
		if s := hostile.Subkeys[0].State(at, nil); s.Valid || s.Revoked || !s.LimitReached {
			t.Errorf("%s: %+v", name, s)
		}
		if s := hostile.Primary.State(at, nil); !s.Valid || s.LimitReached {
			t.Errorf("%s: primary %+v", name, s)
		}
		if _, err := EncryptBytes(text, Keyring{hostile}, &EncryptOptions{Time: at}); !errors.Is(err, onecrypto.ErrLimit) {
			t.Error(name, "encrypting:", err)
		}
	}

	// A key found revoked is revoked, and no limit is reported.
	holder := ringOf(t, secretOctets(t, c))[0]
	if err := holder.Revoke(holder.Primary, RevocationReason{Code: 2}, nil); err != nil {
		t.Fatal(err)
	}
	revoked := publicOf(t, holder)
	if s := revoked.Primary.State(timeOf(c.Primary.Public.Created+60), nil); s.Valid || !s.Revoked || s.LimitReached {
		t.Errorf("revoked: %+v", s)
	}
	if _, err := EncryptBytes(text, Keyring{revoked}, nil); errors.Is(err, onecrypto.ErrLimit) || !errors.Is(err, onecrypto.ErrPolicy) {
		t.Error("revoked:", err)
	}
}

// Revocations on a user ID that a bound leaves unread do not make it revoked.
func TestLimitReachedUserID(t *testing.T) {
	c := publicOf(t, newCertificate(t, Curve25519Legacy))
	at := timeOf(c.Primary.Public.Created + 60)
	own := c.UserIDs[0].Signatures[0]
	n := userIndex(c, c.UserIDs[0].ID) + 1
	hostile := parsed(t, slices.Concat(c.packets[:n], junk(own, packet.SigCertificationRevocation, maxSelfChecks+1), c.packets[n:]))
	// Junk on a user ID is normally found and passed over before judging;
	// past the bound on that search it is not.
	hostile.junk = nil
	if s := hostile.UserIDState(hostile.UserIDs[0], at, nil); s.Signature != nil || s.Revoked || s.Expired || !s.LimitReached {
		t.Errorf("user ID: %+v", s)
	}
	if s := hostile.Primary.State(at, nil); s.Valid || s.Revoked || !s.LimitReached {
		t.Errorf("key: %+v", s)
	}
}

// Forged revocations in a designated revoker's name, ahead of the genuine one,
// end the search: nothing is known, and nothing is claimed.
func TestLimitReachedDesignee(t *testing.T) {
	clean, revoker, revoked := designatedRevocation(t, false)
	at := timeOf(clean.Primary.Public.Created + 60)
	forged := junk(revoked.packets[1].Packet.(*packet.Signature), packet.SigKeyRevocation, maxSelfChecks)
	hostile := parsed(t, slices.Concat(revoked.packets[:1], forged, revoked.packets[1:]))
	if s := hostile.Primary.State(at, nil, revoker); s.Valid || s.Revoked || !s.LimitReached {
		t.Errorf("%+v", s)
	}
}
