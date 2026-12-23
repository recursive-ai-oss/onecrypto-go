// Package agent uses private keys held by a running gpg-agent or ssh-agent.
// The keys never leave the agent: this package asks it to sign, decrypt or
// agree, and checks what comes back.
//
// The agent is reached over a socket the caller names, or a connection the
// caller opens. Nothing is looked for unless asked ([GPGOptions.HomeDir],
// [DefaultGPGHome], [SSHSocketFromEnvironment]), and no program is run: an
// agent that is not running is not started.
//
// The keys are used through the standard interfaces: crypto.Signer,
// crypto.Decrypter and onecrypto.KeyAgreer. A key keeps the context it was
// made with, so that ending the context ends what it is doing.
//
// An agent is not trusted. Its replies are bounded in size and time, and every
// signature is verified against the public key before it is returned.
//
// # ssh-agent and digests
//
// An ssh-agent signs messages, not digests. An Ed25519 key in one is a full
// crypto.Signer. An RSA or ECDSA key has SignMessage, as crypto.MessageSigner
// of Go 1.25 does, and its Sign method returns an error. It works wherever this
// module has what is to be signed: cms, xmldsig, sshsig, pkix, ocsp, openpgp,
// the enrollment clients and onecrypto.SignatureScheme.Sign, but not where only
// a digest is at hand. openpgp keeps at most 16 MiB of a message for such a
// key, and cms needs content held in memory to sign it without signed
// attributes. The agent's own limit on a message applies too
// (SSHOptions.MaxMessageBytes).
//
// # Errors
//
// Failures are an [*Error], which says what kind of failure it was. It never
// holds a passphrase, nor text the agent sent.
package agent

import (
	"context"
	"errors"
	"net"
	"strconv"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
)

// Reason is the kind of a failure.
type Reason int

// The reasons.
const (
	// Unavailable means no agent answers at the socket, or it went away.
	Unavailable Reason = iota + 1
	// KeyNotFound means the agent does not hold the key.
	KeyNotFound
	// Refused means the agent or its user refused the operation.
	Refused
	// Cancelled means the passphrase or confirmation dialogue was cancelled.
	Cancelled
	// BadPassphrase means the passphrase was wrong.
	BadPassphrase
	// Protocol means the agent did not speak the protocol.
	Protocol
	// Limit means a size or time limit was exceeded.
	Limit
	// BadSignature means what the agent returned does not verify.
	BadSignature
	// Algorithm means the key or the agent cannot do what was asked.
	Algorithm
	// Argument means the call was wrong, such as a digest of the wrong
	// length; nothing was sent.
	Argument
)

var reasonNames = [...]string{"", "agent unavailable", "key not found", "refused", "cancelled", "wrong passphrase",
	"protocol error", "limit exceeded", "signature does not verify", "algorithm not supported", "invalid argument"}

// String describes the reason.
func (r Reason) String() string {
	if r > 0 && int(r) < len(reasonNames) {
		return reasonNames[r]
	}
	return "reason " + strconv.Itoa(int(r))
}

// Error is a failed use of an agent.
type Error struct {
	Reason Reason
	// Code is the libgpg-error code of a gpg-agent's refusal, or 0.
	Code uint32
	// Err is the underlying error, which may be nil.
	Err error
}

// Error describes the failure.
func (e *Error) Error() string {
	s := "agent: " + e.Reason.String()
	if e.Code != 0 {
		s += " (gpg-agent error " + strconv.FormatUint(uint64(e.Code), 10) + ")"
	}
	if e.Err != nil {
		s += ": " + e.Err.Error()
	}
	return s
}

// Unwrap returns the underlying error.
func (e *Error) Unwrap() error { return e.Err }

// Is reports whether target is a category of the failure.
func (e *Error) Is(target error) bool {
	switch target {
	case errs.ErrPassphrase:
		return e.Reason == Cancelled || e.Reason == BadPassphrase
	case errs.ErrWrongKey:
		return e.Reason == KeyNotFound || e.Reason == Refused
	case errs.ErrFormat:
		return e.Reason == Protocol || e.Reason == Argument
	case errs.ErrLimit:
		return e.Reason == Limit
	case errs.ErrTampered:
		return e.Reason == BadSignature
	case errs.ErrUnsupported:
		return e.Reason == Algorithm
	}
	return false
}

func fail(r Reason) *Error { return &Error{Reason: r} }

// Dialer opens a connection to an agent.
type Dialer func(ctx context.Context) (net.Conn, error)

// connect opens a connection that ends with ctx and after timeout. The function
// returned closes it.
func connect(ctx context.Context, socket string, dial Dialer, timeout time.Duration) (net.Conn, func(), error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	var c net.Conn
	var err error
	switch {
	case dial != nil:
		c, err = dial(ctx)
	case socket != "":
		c, err = (&net.Dialer{}).DialContext(ctx, "unix", socket)
	default:
		err = errors.New("no socket")
	}
	if err != nil {
		cancel()
		return nil, nil, &Error{Reason: Unavailable, Err: err}
	}
	deadline, _ := ctx.Deadline()
	c.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { c.SetDeadline(time.Unix(1, 0)) })
	return c, func() {
		stop()
		cancel()
		c.Close()
	}, nil
}

// ioFailure classifies an error of the connection.
func ioFailure(ctx context.Context, err error) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return &Error{Reason: Unavailable, Err: context.DeadlineExceeded}
	}
	return &Error{Reason: Unavailable, Err: err}
}
