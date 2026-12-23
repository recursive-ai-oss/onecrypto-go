// Package azurekv uses keys held by Azure Key Vault or Managed HSM through the
// vault's REST API, version 7.4: no SDK. The caller supplies the access
// tokens.
//
// A [Key] of an RSA key is a crypto.Signer and a crypto.Decrypter; of an
// elliptic-curve key a crypto.Signer. The vault is not trusted: replies are
// bounded in size and time, redirects are not followed, and every signature is
// verified against the public key before it is returned. The token appears in
// no error, and nor does any text the vault sent.
package azurekv

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/sigcheck"
	"recursiveai.org/go/onecrypto/internal/standin"
	"recursiveai.org/go/onecrypto/online"
)

const (
	apiVersion         = "7.4"
	defaultMaxResponse = 1 << 20
	defaultTimeout     = 30 * time.Second
	// The longest wait asked for by a vault that is sat out before one retry.
	maxRetryWait = 5 * time.Second
)

// Reason is the kind of a failure.
type Reason int

// The reasons.
const (
	// KeyNotFound means the vault has no such key or version.
	KeyNotFound Reason = iota + 1
	// Unauthorized means there is no access token, or the vault refuses it.
	Unauthorized
	// Forbidden means the caller may not do this with this key.
	Forbidden
	// Throttled means the vault asks to be called less often.
	Throttled
	// BadRequest means the vault refused the request.
	BadRequest
	// Unavailable means the vault could not be reached or failed.
	Unavailable
	// Malformed means the vault's answer cannot be read.
	Malformed
	// Limit means a size limit was exceeded.
	Limit
	// BadSignature means what the vault returned does not verify.
	BadSignature
	// Algorithm means the key does not do that.
	Algorithm
	// Argument means the call was wrong; nothing was sent.
	Argument
)

var reasonNames = [...]string{"", "key not found", "not authorised", "forbidden", "throttled", "the vault refused",
	"vault unavailable", "malformed answer", "limit exceeded", "signature does not verify",
	"algorithm not supported", "invalid argument"}

// String describes the reason.
func (r Reason) String() string {
	if r > 0 && int(r) < len(reasonNames) {
		return reasonNames[r]
	}
	return "reason " + strconv.Itoa(int(r))
}

// Error is a failed use of a vault.
type Error struct {
	Reason Reason
	// Status is the HTTP status of a refusal, or 0, and RetryAfter what the
	// vault asked to be waited.
	Status     int
	RetryAfter time.Duration
	// Code is the vault's error code, such as "KeyNotFound".
	Code string
	// Err is the underlying error, which may be nil.
	Err error
}

// Error describes the failure.
func (e *Error) Error() string {
	s := "azurekv: " + e.Reason.String()
	if e.Status != 0 {
		s += " (HTTP " + strconv.Itoa(e.Status) + ")"
	}
	if e.Code != "" {
		s += " " + e.Code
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
	case errs.ErrWrongKey:
		return e.Reason == KeyNotFound
	case errs.ErrPassphrase:
		return e.Reason == Unauthorized
	case errs.ErrPolicy:
		return e.Reason == Forbidden
	case errs.ErrFormat:
		return e.Reason == Malformed || e.Reason == Argument
	case errs.ErrLimit:
		return e.Reason == Limit || e.Reason == Throttled
	case errs.ErrTampered:
		return e.Reason == BadSignature
	case errs.ErrUnsupported:
		return e.Reason == Algorithm
	}
	return false
}

func fail(r Reason) *Error { return &Error{Reason: r} }

// Options says how a vault is reached.
type Options struct {
	// Token returns an access token for the scope of the vault,
	// https://vault.azure.net/.default (managedhsm.azure.net for an HSM). It is
	// called for every request and may cache.
	Token func(ctx context.Context) (string, error)
	// Fetcher makes the requests. Nil means the default one.
	Fetcher *online.Fetcher
	// MaxResponseBytes bounds each answer. Zero means 1 MiB.
	MaxResponseBytes int64
	// Timeout bounds each request. Zero means 30 seconds.
	Timeout time.Duration
	// StandInSecret keys the bytes [Key.Decrypt] gives for a session key whose
	// PKCS #1 v1.5 padding is wrong: at least 16 random octets, secret and the
	// same in every process that uses the key. Without it such decryption is
	// an error, and the caller supplies the stand-in: see [Key.Decrypt].
	StandInSecret []byte `json:"-"`
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (Options) String() string { return "azurekv.Options" }

// GoString does the same for %#v.
func (v Options) GoString() string { return v.String() }

// Key is a version of a key in a vault.
type Key struct {
	opts       Options
	ctx        context.Context
	id         string // with the version
	name       string
	version    string
	public     crypto.PublicKey
	hsm        bool
	operations []string
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (Key) String() string { return "azurekv.Key" }

// GoString does the same for %#v.
func (v Key) GoString() string { return v.String() }

// Open reads the public key of keyID, the key's address in the vault
// (https://name.vault.azure.net/keys/key, with or without a version). Without a
// version the current one is taken, and kept. The address is the program's own
// configuration and receives the token: never take it from data. ctx applies to
// everything done with the key.
func Open(ctx context.Context, keyID string, opts Options) (*Key, error) {
	u, err := url.Parse(keyID)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fail(Argument)
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 2 || len(parts) > 3 || parts[0] != "keys" || !identifier(parts[1]) || len(parts) == 3 && !identifier(parts[2]) {
		return nil, fail(Argument)
	}
	if len(opts.StandInSecret) != 0 && len(opts.StandInSecret) < 16 {
		return nil, fail(Argument)
	}
	k := &Key{opts: opts, ctx: ctx, id: "https://" + u.Host + "/" + strings.Join(parts, "/"), name: parts[1]}
	var out struct {
		Key struct {
			Kid string   `json:"kid"`
			Kty string   `json:"kty"`
			Ops []string `json:"key_ops"`
			Crv string   `json:"crv"`
			N   string   `json:"n"`
			E   string   `json:"e"`
			X   string   `json:"x"`
			Y   string   `json:"y"`
		} `json:"key"`
	}
	if err := k.call(http.MethodGet, k.id, nil, &out); err != nil {
		return nil, err
	}
	// The version answered is the one used from here on; the host stays ours.
	kid, err := url.Parse(out.Key.Kid)
	if err != nil {
		return nil, fail(Malformed)
	}
	got := strings.Split(strings.Trim(kid.Path, "/"), "/")
	if len(got) != 3 || got[0] != "keys" || !strings.EqualFold(got[1], parts[1]) || !identifier(got[2]) ||
		len(parts) == 3 && got[2] != parts[2] {
		return nil, fail(Malformed)
	}
	k.version, k.operations = got[2], out.Key.Ops
	k.id = "https://" + u.Host + "/keys/" + parts[1] + "/" + k.version
	k.hsm = strings.HasSuffix(out.Key.Kty, "-HSM")
	number := func(s string) *big.Int {
		b, err := decode64(s)
		if err != nil || len(b) > 2048 {
			return new(big.Int)
		}
		return new(big.Int).SetBytes(b) // public
	}
	switch strings.TrimSuffix(out.Key.Kty, "-HSM") {
	case "RSA":
		n, e := number(out.Key.N), number(out.Key.E)
		if n.BitLen() < 1024 || e.BitLen() > 31 || e.Int64() < 3 {
			return nil, fail(Malformed)
		}
		k.public = &rsa.PublicKey{N: n, E: int(e.Int64())}
	case "EC":
		curve := map[string]elliptic.Curve{"P-256": elliptic.P256(), "P-384": elliptic.P384(), "P-521": elliptic.P521()}[out.Key.Crv]
		if curve == nil {
			return nil, fail(Algorithm)
		}
		pub := &ecdsa.PublicKey{Curve: curve, X: number(out.Key.X), Y: number(out.Key.Y)}
		// ECDH checks that the point is on the curve.
		if _, err := pub.ECDH(); err != nil {
			return nil, fail(Malformed)
		}
		if _, err := x509.MarshalPKIXPublicKey(pub); err != nil {
			return nil, fail(Malformed)
		}
		k.public = pub
	default:
		return nil, fail(Algorithm)
	}
	return k, nil
}

func identifier(s string) bool {
	return s != "" && len(s) <= 127 && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-") == ""
}

func decode64(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

// Public returns the public key.
func (k *Key) Public() crypto.PublicKey { return k.public }

// Name returns the key's name in the vault.
func (k *Key) Name() string { return k.name }

// Version returns the version of the key in use.
func (k *Key) Version() string { return k.version }

// HSMProtected reports whether the key is held in a hardware security module.
func (k *Key) HSMProtected() bool { return k.hsm }

func (k *Key) may(operation string) bool { return slices.Contains(k.operations, operation) }

// safeCode keeps an error code only if it is letters, which a token is not.
func safeCode(s string) string {
	if len(s) > 64 || strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
		return ""
	}
	return s
}

// call makes one request, again after a short wait if the vault is throttling.
func (k *Key) call(method, address string, in, out any) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return &Error{Reason: Argument, Err: err}
		}
	}
	limit, timeout := k.opts.MaxResponseBytes, k.opts.Timeout
	if limit <= 0 {
		limit = defaultMaxResponse
	}
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	for attempt := 0; ; attempt++ {
		// A failure before the first request leaves the vault unasked. A
		// later one follows a request, so it stays part of that one.
		unsent := func(err error) error {
			if attempt == 0 {
				return errs.Unattempted(err)
			}
			return errs.Attempted(err)
		}
		if err := k.ctx.Err(); err != nil {
			return unsent(err)
		}
		if k.opts.Token == nil {
			return unsent(fail(Unauthorized))
		}
		token, err := k.opts.Token(k.ctx)
		if err != nil {
			return unsent(&Error{Reason: Unauthorized, Err: err})
		}
		if token == "" || strings.ContainsFunc(token, func(r rune) bool { return r <= ' ' || r >= 0x7f }) {
			return unsent(fail(Unauthorized))
		}
		if err := k.ctx.Err(); err != nil {
			return unsent(err)
		}
		header := http.Header{"Authorization": {"Bearer " + token}, "Accept": {"application/json"}}
		if body != nil {
			header.Set("Content-Type", "application/json")
		}
		res, err := k.opts.Fetcher.Do(k.ctx, &online.Request{Method: method, URL: address + "?api-version=" + apiVersion,
			Header: header, Body: body, Trusted: true, RequireHTTPS: true, MaxRedirects: -1,
			MaxResponseBytes: limit, Timeout: timeout})
		if err == nil {
			answer := bytes.TrimSpace(res.Body)
			if len(answer) == 0 || answer[0] != '{' || json.Unmarshal(answer, out) != nil {
				return fail(Malformed)
			}
			return nil
		}
		e := k.failure(res, err)
		var ve *Error
		if attempt == 0 && errors.As(e, &ve) && ve.Reason == Throttled && ve.RetryAfter > 0 && ve.RetryAfter <= maxRetryWait {
			select {
			case <-time.After(ve.RetryAfter):
				continue
			case <-k.ctx.Done():
				return k.ctx.Err()
			}
		}
		// The request was sent, whatever the error of the transport says.
		return errs.Attempted(e)
	}
}

func (k *Key) failure(res *online.Response, err error) error {
	if k.ctx.Err() != nil {
		return k.ctx.Err()
	}
	var fe *online.Error
	if !errors.As(err, &fe) {
		return &Error{Reason: Unavailable, Err: err}
	}
	switch fe.Reason {
	case online.ResponseTooLarge:
		return &Error{Reason: Limit, Err: fe}
	case online.HTTPStatus:
	default:
		return &Error{Reason: Unavailable, Err: fe}
	}
	e := &Error{Reason: BadRequest, Status: fe.Status, RetryAfter: fe.RetryAfter}
	switch {
	case fe.Status == http.StatusUnauthorized:
		e.Reason = Unauthorized
	case fe.Status == http.StatusForbidden:
		e.Reason = Forbidden
	case fe.Status == http.StatusNotFound:
		e.Reason = KeyNotFound
	case fe.Status == http.StatusTooManyRequests:
		e.Reason = Throttled
	case fe.Status >= 500:
		e.Reason = Unavailable
	}
	var body struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if res != nil && json.Unmarshal(res.Body, &body) == nil {
		e.Code = safeCode(body.Error.Code)
	}
	return e
}

// operation posts a value to one of the key's operations.
func (k *Key) operation(name, alg string, value []byte) ([]byte, error) {
	var out struct {
		Value string `json:"value"`
	}
	in := struct {
		Alg   string `json:"alg"`
		Value string `json:"value"`
	}{alg, base64.RawURLEncoding.EncodeToString(value)}
	if err := k.call(http.MethodPost, k.id+"/"+name, in, &out); err != nil {
		return nil, err
	}
	b, err := decode64(out.Value)
	if err != nil {
		return nil, fail(Malformed)
	}
	return b, nil
}

// signing returns the vault's name of the signature algorithm, or "".
func (k *Key) signing(opts crypto.SignerOpts) string {
	if opts == nil || !k.may("sign") {
		return ""
	}
	bits := map[crypto.Hash]string{crypto.SHA256: "256", crypto.SHA384: "384", crypto.SHA512: "512"}[opts.HashFunc()]
	if bits == "" {
		return ""
	}
	if _, ok := k.public.(*ecdsa.PublicKey); ok {
		// The vault ties each algorithm to a curve: the curve decides, and the
		// digest is cut or padded to its size.
		return map[int]string{32: "ES256", 48: "ES384", 66: "ES512"}[sigcheck.OrderSize(k.public)]
	}
	if pss, ok := opts.(*rsa.PSSOptions); ok {
		switch pss.SaltLength {
		case rsa.PSSSaltLengthAuto, rsa.PSSSaltLengthEqualsHash, opts.HashFunc().Size():
			return "PS" + bits
		}
		return ""
	}
	return "RS" + bits
}

// Supports reports whether the key can sign with opts.
func (k *Key) Supports(opts crypto.SignerOpts) bool { return k.signing(opts) != "" }

// fit gives a digest the length the vault asks of an elliptic-curve algorithm.
// ECDSA takes the leftmost bits of a longer digest and a shorter one as a
// smaller number (FIPS 186-5 6.4), so neither step changes the signature.
func fit(digest []byte, size int) []byte {
	if len(digest) >= size {
		return digest[:size]
	}
	out := make([]byte, size)
	copy(out[size-len(digest):], digest)
	return out
}

// Sign signs digest, the hash opts names, and returns the signature as a key in
// memory would: ECDSA in DER. random is not used.
func (k *Key) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	alg := k.signing(opts)
	if alg == "" {
		return nil, fail(Algorithm)
	}
	if len(digest) != opts.HashFunc().Size() {
		return nil, fail(Argument)
	}
	send := digest
	n := sigcheck.OrderSize(k.public)
	if n != 0 {
		// P-521 takes 64 octets (SHA-512), a shorter number than its order.
		send = fit(digest, map[int]int{32: 32, 48: 48, 66: 64}[n])
	}
	sig, err := k.operation("sign", alg, send)
	if err != nil {
		return nil, err
	}
	if n != 0 {
		if len(sig) != 2*n {
			return nil, fail(BadSignature)
		}
		sig = sigcheck.DER(sig[:n], sig[n:])
	}
	if !sigcheck.Verify(k.public, digest, sig, opts) {
		return nil, fail(BadSignature)
	}
	return sig, nil
}

// decryption returns the vault's name of the encryption algorithm, or "".
func (k *Key) decryption(opts crypto.DecrypterOpts) string {
	if _, ok := k.public.(*rsa.PublicKey); !ok || !k.may("decrypt") {
		return ""
	}
	switch o := opts.(type) {
	case nil, *rsa.PKCS1v15DecryptOptions:
		return "RSA1_5"
	case *rsa.OAEPOptions:
		if o == nil || len(o.Label) != 0 || o.MGFHash != 0 && o.MGFHash != o.Hash {
			return ""
		}
		switch o.Hash {
		case crypto.SHA1:
			return "RSA-OAEP"
		case crypto.SHA256:
			return "RSA-OAEP-256"
		}
	}
	return ""
}

// SupportsDecryption reports whether the key can decrypt with opts: PKCS #1
// v1.5, or OAEP with SHA-1 or SHA-256 and no label.
func (k *Key) SupportsDecryption(opts crypto.DecrypterOpts) bool { return k.decryption(opts) != "" }

// Decrypt has the vault decrypt ciphertext. Every refusal of the ciphertext is
// rsa.ErrDecryption.
//
// With the SessionKeyLen of rsa.PKCS1v15DecryptOptions, as cms sets, and with
// Options.StandInSecret, a ciphertext the vault refuses gives stand-in bytes
// from that secret and no error. Without the secret such a ciphertext, and a
// plaintext of another length, is rsa.ErrDecryption: the caller has to go on
// with a stand-in of its own that is the same every time for the same
// ciphertext, as packages cms and openpgp do. Answering a stranger with the
// error, or with random bytes, shows whether the PKCS #1 v1.5 padding was
// right, as it does without a SessionKeyLen. random is not used.
//
// An error matches onecrypto.ErrKeyUnavailable when the vault was not asked: no
// token, or the context had ended. An answer of the vault never does, whatever
// its status.
func (k *Key) Decrypt(_ io.Reader, ciphertext []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	alg := k.decryption(opts)
	if alg == "" {
		return nil, fail(Algorithm)
	}
	pub := k.public.(*rsa.PublicKey)
	sessionKey := 0
	if o, ok := opts.(*rsa.PKCS1v15DecryptOptions); ok && o != nil {
		sessionKey = o.SessionKeyLen
	}
	if sessionKey < 0 || sessionKey > pub.Size()-11 {
		return nil, fail(Argument)
	}
	var other []byte
	if sessionKey > 0 && len(k.opts.StandInSecret) != 0 {
		var err error
		if other, err = standin.Key(k.opts.StandInSecret, pub, ciphertext, sessionKey); err != nil {
			return nil, err
		}
	}
	if len(ciphertext) != pub.Size() {
		return nil, rsa.ErrDecryption
	}
	plain, err := k.operation("decrypt", alg, ciphertext)
	var ve *Error
	if err != nil && !(errors.As(err, &ve) && ve.Reason == BadRequest) {
		return nil, err
	}
	if other == nil {
		if err != nil || sessionKey > 0 && len(plain) != sessionKey {
			return nil, rsa.ErrDecryption
		}
		return plain, nil
	}
	// The vault has already told good padding from bad; a plaintext of the
	// wrong length takes the same path.
	if err != nil || len(plain) != len(other) {
		return other, nil
	}
	return plain, nil
}
