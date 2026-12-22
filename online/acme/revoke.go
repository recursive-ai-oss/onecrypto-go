package acme

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/online"
	"recursiveai.org/go/onecrypto/online/internal/enroll"
	"recursiveai.org/go/onecrypto/pkix"
)

// Revoke revokes the DER certificate cert (RFC 8555 7.6) with a reason code of
// RFC 5280 5.3.1. A nil key revokes as the account; otherwise key is the
// private key of the certificate itself and no account is needed.
func (c *Client) Revoke(ctx context.Context, cert []byte, reason pkix.RevocationReason, key crypto.Signer) error {
	d, err := c.Discover(ctx)
	if err != nil {
		return err
	}
	if d.RevokeCert == "" {
		return enroll.Unsupported("acme: the authority offers no revocation")
	}
	payload := struct {
		Certificate string `json:"certificate"`
		Reason      int    `json:"reason,omitempty"`
	}{b64.EncodeToString(cert), int(reason)}
	_, err = c.post(ctx, signed{url: d.RevokeCert, payload: payload, key: key})
	return err
}

// CertificateID is the identifier renewal information is asked for (RFC 9773
// 4.1): the authority key identifier and the serial number.
func CertificateID(cert *x509.Certificate) (string, error) {
	if cert == nil || len(cert.AuthorityKeyId) == 0 || cert.SerialNumber == nil || cert.SerialNumber.Sign() < 0 {
		return "", enroll.Unsupported("acme: the certificate lacks an authority key identifier or a serial number")
	}
	serial := cert.SerialNumber.Bytes()
	if len(serial) == 0 || serial[0]&0x80 != 0 {
		serial = append([]byte{0}, serial...)
	}
	return b64.EncodeToString(cert.AuthorityKeyId) + "." + b64.EncodeToString(serial), nil
}

// RenewalInfo is when the authority suggests renewing a certificate.
type RenewalInfo struct {
	Start, End     time.Time
	ExplanationURL string
	// RetryAfter is how long to wait before asking again, zero when the server
	// does not say.
	RetryAfter time.Duration
}

// RenewalInfo asks for the suggested renewal window of cert (RFC 9773 4).
func (c *Client) RenewalInfo(ctx context.Context, cert *x509.Certificate) (*RenewalInfo, error) {
	id, err := CertificateID(cert)
	if err != nil {
		return nil, err
	}
	d, err := c.Discover(ctx)
	if err != nil {
		return nil, err
	}
	if d.RenewalInfo == "" {
		return nil, enroll.Unsupported("acme: the authority offers no renewal information")
	}
	res, err := c.fetch(ctx, &online.Request{URL: strings.TrimSuffix(d.RenewalInfo, "/") + "/" + id})
	if err != nil {
		return nil, refusal(res, err)
	}
	info, err := parseRenewalInfo(res.Body)
	if err != nil {
		return nil, err
	}
	info.RetryAfter, _ = enroll.RetryAfter(res.Header, time.Now())
	return info, nil
}

func parseRenewalInfo(data []byte) (*RenewalInfo, error) {
	var v struct {
		SuggestedWindow json.RawMessage `json:"suggestedWindow"`
		ExplanationURL  string          `json:"explanationURL"`
	}
	if err := decode(data, &v, "renewal information"); err != nil {
		return nil, err
	}
	var w struct {
		Start time.Time `json:"start"`
		End   time.Time `json:"end"`
	}
	if err := decode(v.SuggestedWindow, &w, "renewal window"); err != nil {
		return nil, err
	}
	// RFC 9773 4.2: end must be after start.
	if w.Start.IsZero() || !w.End.After(w.Start) {
		return nil, enroll.Malformed("acme: the renewal window is not a window")
	}
	return &RenewalInfo{Start: w.Start, End: w.End, ExplanationURL: v.ExplanationURL}, nil
}
