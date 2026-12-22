package agent

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/binary"
	"io"
	"os"
	"time"

	"recursiveai.org/go/onecrypto/internal/sigcheck"
	"recursiveai.org/go/onecrypto/sshkey"
)

// The SSH agent protocol, draft-ietf-sshm-ssh-agent.
const (
	sshFailure           = 5
	sshRequestIdentities = 11
	sshIdentitiesAnswer  = 12
	sshSignRequest       = 13
	sshSignResponse      = 14

	sshRSASHA256 = 2
	sshRSASHA512 = 4

	// The most an ssh-agent reads in one message, as OpenSSH has it.
	defaultSSHMessage = 256 << 10
	maxSSHIdentities  = 2048
)

// SSHOptions says where an ssh-agent is.
type SSHOptions struct {
	// Socket is the path of the agent's Unix socket.
	Socket string
	// Dial, if set, opens the connection instead: a named pipe on Windows, or a
	// forwarded agent.
	Dial Dialer
	// MaxMessageBytes bounds every message sent and received. Zero means
	// 256 KiB.
	MaxMessageBytes int
	// Timeout bounds one operation, any confirmation the user is asked for
	// included. Zero means 2 minutes.
	Timeout time.Duration
}

// SSHSocketFromEnvironment returns the socket SSH_AUTH_SOCK names, or "".
func SSHSocketFromEnvironment() string { return os.Getenv("SSH_AUTH_SOCK") }

// SSH talks to an ssh-agent. It is safe for use by several goroutines.
type SSH struct{ opts SSHOptions }

// NewSSH returns a client. It does no I/O.
func NewSSH(o SSHOptions) *SSH {
	if o.MaxMessageBytes <= 0 {
		o.MaxMessageBytes = defaultSSHMessage
	}
	if o.Timeout <= 0 {
		o.Timeout = 2 * time.Minute
	}
	return &SSH{o}
}

// SSHIdentity is a key an ssh-agent holds, as it describes it.
type SSHIdentity struct {
	// Blob is the public key in the SSH wire encoding.
	Blob    []byte
	Comment string
}

// call sends one request and reads one reply.
func (a *SSH) call(ctx context.Context, kind byte, body []byte) (byte, []byte, error) {
	if len(body)+1 > a.opts.MaxMessageBytes {
		return 0, nil, fail(Limit)
	}
	c, done, err := connect(ctx, a.opts.Socket, a.opts.Dial, a.opts.Timeout)
	if err != nil {
		return 0, nil, err
	}
	defer done()
	msg := binary.BigEndian.AppendUint32(nil, uint32(len(body)+1))
	msg = append(append(msg, kind), body...)
	if _, err := c.Write(msg); err != nil {
		return 0, nil, ioFailure(ctx, err)
	}
	var head [4]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		return 0, nil, ioFailure(ctx, err)
	}
	n := binary.BigEndian.Uint32(head[:])
	if n == 0 {
		return 0, nil, fail(Protocol)
	}
	if uint64(n) > uint64(a.opts.MaxMessageBytes) {
		return 0, nil, fail(Limit)
	}
	reply := make([]byte, n)
	if _, err := io.ReadFull(c, reply); err != nil {
		if ctx.Err() != nil {
			return 0, nil, ctx.Err()
		}
		return 0, nil, &Error{Reason: Protocol, Err: err}
	}
	return reply[0], reply[1:], nil
}

// next takes a length-prefixed string off b.
func next(b []byte) (s, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

// Identities lists the keys the agent holds, in its order.
func (a *SSH) Identities(ctx context.Context) ([]SSHIdentity, error) {
	kind, body, err := a.call(ctx, sshRequestIdentities, nil)
	if err != nil {
		return nil, err
	}
	if kind == sshFailure {
		return nil, fail(Refused)
	}
	if kind != sshIdentitiesAnswer || len(body) < 4 {
		return nil, fail(Protocol)
	}
	n := binary.BigEndian.Uint32(body)
	body = body[4:]
	if n > maxSSHIdentities {
		return nil, fail(Limit)
	}
	out := []SSHIdentity{}
	for range n {
		blob, rest, ok := next(body)
		if !ok {
			return nil, fail(Protocol)
		}
		comment, rest, ok := next(rest)
		if !ok {
			return nil, fail(Protocol)
		}
		out, body = append(out, SSHIdentity{Blob: blob, Comment: string(comment)}), rest
	}
	if len(body) != 0 {
		return nil, fail(Protocol)
	}
	return out, nil
}

// Key returns the agent's key whose public key is pub: an *sshkey.PublicKey or a
// standard public key. Keys of types this package cannot use, certificates and
// security keys among them, are not found.
//
// The result is a crypto.Signer. ctx applies to everything done with it.
func (a *SSH) Key(ctx context.Context, pub crypto.PublicKey) (*SSHKey, error) {
	want, ok := pub.(*sshkey.PublicKey)
	if !ok || want == nil {
		var err error
		if want, err = sshkey.NewPublicKey(pub); err != nil {
			return nil, &Error{Reason: Argument, Err: err}
		}
	}
	list, err := a.Identities(ctx)
	if err != nil {
		return nil, err
	}
	for _, id := range list {
		if string(id.Blob) != string(want.Blob) {
			continue
		}
		parsed, err := sshkey.ParsePublicKey(id.Blob)
		if err != nil {
			return nil, &Error{Reason: Protocol, Err: err}
		}
		switch parsed.Key().(type) {
		case *rsa.PublicKey, *ecdsa.PublicKey, ed25519.PublicKey:
		default:
			return nil, fail(Algorithm)
		}
		if parsed.Application() != "" || parsed.Type != want.Type {
			return nil, fail(Algorithm)
		}
		return &SSHKey{agent: a, ctx: ctx, public: parsed, comment: id.Comment}, nil
	}
	return nil, fail(KeyNotFound)
}

// SSHKey is a key held by an ssh-agent. It signs RSA with SHA-256 or SHA-512
// (never SHA-1), ECDSA with the hash of its curve, and Ed25519.
type SSHKey struct {
	agent   *SSH
	ctx     context.Context
	public  *sshkey.PublicKey
	comment string
}

// Public returns the public key.
func (k *SSHKey) Public() crypto.PublicKey { return k.public.Key() }

// Comment returns the comment the agent keeps with the key.
func (k *SSHKey) Comment() string { return k.comment }

// algorithm returns the signature format name and the flags for opts, or false.
func (k *SSHKey) algorithm(opts crypto.SignerOpts) (string, uint32, bool) {
	if opts == nil {
		return "", 0, false
	}
	switch pub := k.public.Key().(type) {
	case *rsa.PublicKey:
		if _, pss := opts.(*rsa.PSSOptions); pss {
			break
		}
		switch opts.HashFunc() {
		case crypto.SHA256:
			return "rsa-sha2-256", sshRSASHA256, true
		case crypto.SHA512:
			return "rsa-sha2-512", sshRSASHA512, true
		}
	case *ecdsa.PublicKey:
		// RFC 5656 6.2.1: the hash follows from the curve.
		h := crypto.SHA256
		switch bits := pub.Curve.Params().BitSize; {
		case bits > 384:
			h = crypto.SHA512
		case bits > 256:
			h = crypto.SHA384
		}
		return k.public.Type, 0, opts.HashFunc() == h
	case ed25519.PublicKey:
		o, ed := opts.(*ed25519.Options)
		return "ssh-ed25519", 0, opts.HashFunc() == 0 && (!ed || o.Context == "")
	}
	return "", 0, false
}

// Supports reports whether the key can sign with opts.
func (k *SSHKey) Supports(opts crypto.SignerOpts) bool {
	_, _, ok := k.algorithm(opts)
	return ok
}

// Sign signs with an Ed25519 key, whose input is the message. An ssh-agent
// cannot sign a digest, so it returns an error for RSA and ECDSA keys: see
// [SSHKey.SignMessage]. random is not used.
func (k *SSHKey) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if _, ok := k.public.Key().(ed25519.PublicKey); !ok {
		return nil, fail(Algorithm)
	}
	return k.SignMessage(nil, message, opts)
}

// SignMessage signs message, hashing it as opts says, and returns the signature
// in the form crypto.Signer implementations use: DER for ECDSA. random is not
// used.
func (k *SSHKey) SignMessage(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	_, sig, err := k.sign(message, opts)
	return sig, err
}

// SignSSH signs message and returns the signature as SSH encodes it
// (RFC 4253 6.6): the algorithm name and the value, each as a string.
func (k *SSHKey) SignSSH(message []byte, opts crypto.SignerOpts) ([]byte, error) {
	encoded, _, err := k.sign(message, opts)
	return encoded, err
}

func (k *SSHKey) sign(message []byte, opts crypto.SignerOpts) (encoded, signature []byte, err error) {
	name, flags, ok := k.algorithm(opts)
	if !ok {
		return nil, nil, fail(Algorithm)
	}
	if len(message) > k.agent.opts.MaxMessageBytes {
		return nil, nil, fail(Limit)
	}
	body := sshkey.AppendString(nil, k.public.Blob)
	body = sshkey.AppendString(body, message)
	body = binary.BigEndian.AppendUint32(body, flags)
	kind, reply, err := k.agent.call(k.ctx, sshSignRequest, body)
	if err != nil {
		return nil, nil, err
	}
	if kind == sshFailure {
		return nil, nil, fail(Refused)
	}
	encoded, rest, ok := next(reply)
	if kind != sshSignResponse || !ok || len(rest) != 0 {
		return nil, nil, fail(Protocol)
	}
	format, rest, ok := next(encoded)
	if !ok {
		return nil, nil, fail(Protocol)
	}
	value, rest, ok := next(rest)
	if !ok || len(rest) != 0 {
		return nil, nil, fail(Protocol)
	}
	// The agent may not answer with another algorithm than asked, SHA-1 for one.
	if string(format) != name {
		return nil, nil, fail(Protocol)
	}
	signature = value
	input := message
	if _, ecc := k.public.Key().(*ecdsa.PublicKey); ecc {
		r, rest, ok1 := next(value)
		s, rest, ok2 := next(rest)
		if !ok1 || !ok2 || len(rest) != 0 || len(r) > 100 || len(s) > 100 {
			return nil, nil, fail(Protocol)
		}
		signature = sigcheck.DER(r, s)
	}
	if h := opts.HashFunc(); h != 0 {
		d := h.New()
		d.Write(message)
		input = d.Sum(nil)
	}
	if !sigcheck.Verify(k.public.Key(), input, signature, opts) {
		return nil, nil, fail(BadSignature)
	}
	return encoded, signature, nil
}
