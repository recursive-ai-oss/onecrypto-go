package acme

import (
	"context"
	"crypto"
	"encoding/json"

	"recursiveai.org/go/onecrypto/online/internal/enroll"
)

// Account is an account at the authority (RFC 8555 7.1.2).
type Account struct {
	URL     string   `json:"-"`
	Status  string   `json:"status"`
	Contact []string `json:"contact"`
}

// AccountOptions says how to make or find an account. The zero value agrees to
// no terms and gives no contact.
type AccountOptions struct {
	// Contact holds URLs such as "mailto:admin@example.org".
	Contact []string
	// AgreeToTerms states that the caller accepts the terms of service the
	// directory names. An authority that has terms refuses without it.
	AgreeToTerms bool
	// OnlyExisting looks the account of the key up and makes none.
	OnlyExisting bool
	// ExternalKeyID and ExternalMACKey bind the account to one held with the
	// authority outside ACME (RFC 8555 7.3.4). The key is secret.
	ExternalKeyID  string
	ExternalMACKey []byte `json:"-"`
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (AccountOptions) String() string { return "acme.AccountOptions" }

// GoString does the same for %#v.
func (v AccountOptions) GoString() string { return v.String() }

// Thumbprint returns the thumbprint of the account key.
func (c *Client) Thumbprint() (string, error) {
	if c.Key == nil {
		return "", enroll.Unsupported("acme: no account key")
	}
	return Thumbprint(c.Key.Public())
}

// NewAccount registers the account key, or finds its account, and sets
// Account. A nil opts is the zero value.
func (c *Client) NewAccount(ctx context.Context, opts *AccountOptions) (*Account, error) {
	if opts == nil {
		opts = &AccountOptions{}
	}
	d, err := c.Discover(ctx)
	if err != nil {
		return nil, err
	}
	req := struct {
		Contact      []string        `json:"contact,omitempty"`
		Agreed       bool            `json:"termsOfServiceAgreed,omitempty"`
		OnlyExisting bool            `json:"onlyReturnExisting,omitempty"`
		Binding      json.RawMessage `json:"externalAccountBinding,omitempty"`
	}{Contact: opts.Contact, Agreed: opts.AgreeToTerms, OnlyExisting: opts.OnlyExisting}
	if opts.ExternalKeyID != "" || len(opts.ExternalMACKey) > 0 {
		if opts.ExternalKeyID == "" || len(opts.ExternalMACKey) == 0 || c.Key == nil {
			return nil, enroll.Unsupported("acme: external account binding needs a key identifier and a MAC key")
		}
		if req.Binding, err = bindAccount(c.Key.Public(), opts.ExternalKeyID, opts.ExternalMACKey, d.NewAccount); err != nil {
			return nil, err
		}
	}
	res, err := c.post(ctx, signed{url: d.NewAccount, payload: req})
	if err != nil {
		return nil, err
	}
	location := res.Header.Get("Location")
	if !isHTTPS(location) {
		return nil, enroll.Malformed("acme: the answer does not say where the account is")
	}
	a, err := parseAccount(res.Body)
	if err != nil {
		return nil, err
	}
	a.URL = location
	c.Account = location
	return a, nil
}

func parseAccount(data []byte) (*Account, error) {
	var a Account
	if err := decode(data, &a, "account"); err != nil {
		return nil, err
	}
	return &a, nil
}

func (c *Client) account(ctx context.Context, payload any) (*Account, error) {
	if c.Account == "" {
		return nil, enroll.Unsupported("acme: the client has no account")
	}
	res, err := c.post(ctx, signed{url: c.Account, payload: payload})
	if err != nil {
		return nil, err
	}
	a, err := parseAccount(res.Body)
	if err != nil {
		return nil, err
	}
	a.URL = c.Account
	return a, nil
}

// GetAccount reads the account.
func (c *Client) GetAccount(ctx context.Context) (*Account, error) { return c.account(ctx, nil) }

// UpdateContacts replaces the contacts of the account. An empty list removes
// them.
func (c *Client) UpdateContacts(ctx context.Context, contact []string) (*Account, error) {
	if contact == nil {
		contact = []string{}
	}
	return c.account(ctx, map[string]any{"contact": contact})
}

// Deactivate closes the account for good (RFC 8555 7.3.6).
func (c *Client) Deactivate(ctx context.Context) (*Account, error) {
	return c.account(ctx, map[string]any{"status": "deactivated"})
}

// ChangeKey moves the account to another key (RFC 8555 7.3.5) and, when the
// authority accepts it, sets Key. Keep the new key before the old one is
// thrown away.
func (c *Client) ChangeKey(ctx context.Context, key crypto.Signer) error {
	if key == nil || c.Key == nil || c.Account == "" {
		return enroll.Unsupported("acme: a key change needs an account, its key and the new key")
	}
	d, err := c.Discover(ctx)
	if err != nil {
		return err
	}
	if d.KeyChange == "" {
		return enroll.Unsupported("acme: the authority offers no key change")
	}
	old, _, _, err := publicJWK(c.Key.Public())
	if err != nil {
		return err
	}
	payload, err := json.Marshal(map[string]any{"account": c.Account, "oldKey": json.RawMessage(old)})
	if err != nil {
		return err
	}
	inner, err := signJWS(key, "", "", d.KeyChange, payload)
	if err != nil {
		return err
	}
	if _, err := c.post(ctx, signed{url: d.KeyChange, payload: json.RawMessage(inner)}); err != nil {
		return err
	}
	c.Key = key
	return nil
}
