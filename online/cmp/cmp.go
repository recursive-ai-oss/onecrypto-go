// Package cmp gets and revokes certificates over the Certificate Management
// Protocol (RFC 9810) with the HTTP transfer of RFC 9811, the algorithms of
// RFC 9481 and requests in the form of RFC 4211.
//
// [Enroll] gets a certificate for a new key in one call. A [Client] sends the
// initialization, certification, key update, PKCS #10 and revocation
// requests, polls, and confirms what it accepts.
//
// # What is checked
//
// Every reply must carry the transaction identifier of the request, echo its
// nonce and be protected as the request was: with the shared secret, or with a
// signature. A signed reply must name Client.Recipient as its sender when that
// is set.
// A signer must be one of Client.Trusted, or have a valid path to one of them
// and the extended key usage id-kp-cmcCA or id-kp-cmcRA (RFC 9483 3.4), and
// its certificate must allow digital signatures. The fields AllowSignedReplies,
// AllowSignerWithoutRole and AllowOtherSender of Client relax these rules one
// by one. Revocation of the server's certificate is not checked. Nothing is returned before that holds for every reply of the exchange,
// the confirmation included. An issued certificate must hold the requested
// key, subject and names, and must not be signed with MD5, or with SHA-1
// unless allowed. It is not validated against a trust anchor.
//
// The transport is not what identifies the server, so an http address is
// fine: the protection of the messages does that. A password-based secret can
// be guessed at offline by anyone who sees a message; give it enough entropy.
//
// # Errors
//
// A nil error means the certificate is there, or the revocation was accepted.
// A refusal is a [*StatusError] or an *online.Error; both match
// online.ErrRejected. A request still undecided after Client.MaxPollWait is a
// [*PendingError], which [Client.Poll] takes up again. An answer that cannot be read matches
// onecrypto.ErrFormat, one that does not prove what it claims
// onecrypto.ErrTampered, and an exceeded bound onecrypto.ErrLimit.
package cmp

import (
	"crypto"
	"encoding/asn1"
	"strings"

	"recursiveai.org/go/onecrypto/online"
	"recursiveai.org/go/onecrypto/online/internal/enroll"
	"recursiveai.org/go/onecrypto/pkix"
)

// Status is a PKIStatus (RFC 9810 5.2.3).
type Status int

// The statuses.
const (
	Accepted Status = iota
	GrantedWithModifications
	Rejection
	Waiting
	RevocationWarning
	RevocationNotification
	KeyUpdateWarning
)

var statusNames = [...]string{"accepted", "granted-with-modifications", "rejection", "waiting", "revocation-warning",
	"revocation-notification", "key-update-warning"}

// String returns the status as a hyphenated word.
func (s Status) String() string {
	if s >= 0 && int(s) < len(statusNames) {
		return statusNames[s]
	}
	return "unknown"
}

var failureNames = [...]string{"bad-alg", "bad-message-check", "bad-request", "bad-time", "bad-cert-id",
	"bad-data-format", "wrong-authority", "incorrect-data", "missing-time-stamp", "bad-pop", "cert-revoked",
	"cert-confirmed", "wrong-integrity", "bad-recipient-nonce", "time-not-available", "unaccepted-policy",
	"unaccepted-extension", "add-info-not-available", "bad-sender-nonce", "bad-cert-template", "signer-not-trusted",
	"transaction-id-in-use", "unsupported-version", "not-authorized", "system-unavail", "system-failure",
	"duplicate-cert-req"}

// StatusError is a refusal by the server. It matches online.ErrRejected.
type StatusError struct {
	Status Status
	// Failures are the failure bits, such as "bad-pop".
	Failures []string
	// Text is what the server wrote.
	Text []string
	// Unauthenticated marks an error message whose protection was missing or
	// did not verify: anyone on the path could have sent it.
	Unauthenticated bool
}

// Error returns the status, failures and text.
func (e *StatusError) Error() string {
	s := "cmp: the server refused: " + e.Status.String()
	if len(e.Failures) > 0 {
		s += " (" + strings.Join(e.Failures, ", ") + ")"
	}
	if len(e.Text) > 0 {
		s += ": " + enroll.Text(strings.Join(e.Text, "; "))
	}
	if e.Unauthenticated {
		s += " (unauthenticated message)"
	}
	return s
}

// Is matches online.ErrRejected.
func (e *StatusError) Is(target error) bool { return target == online.ErrRejected }

// Protection is how the client's messages are protected, and how replies are
// expected to be. Set Secret, or Certificate and Key.
type Protection struct {
	// Secret is the shared secret of password-based protection. KeyID tells
	// the server which it is (RFC 9483 4.1).
	Secret []byte `json:"-"`
	KeyID  []byte
	// PBMAC1 selects PBMAC1 (RFC 9481 6.1.2) in place of the older
	// PasswordBasedMac.
	PBMAC1 bool
	// Iterations is the iteration count of the client's messages. Zero means
	// 10000.
	Iterations int

	// Certificate and Key sign the client's messages. Key may be held
	// elsewhere. Chain holds the issuers to send along.
	Certificate *pkix.Certificate
	Key         crypto.Signer `json:"-"`
	Chain       []*pkix.Certificate
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (Protection) String() string { return "cmp.Protection" }

// GoString does the same for %#v.
func (v Protection) GoString() string { return v.String() }

var (
	oidImplicitConfirm = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 4, 13}
	oidOldCertID       = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 5, 1, 5}
)
