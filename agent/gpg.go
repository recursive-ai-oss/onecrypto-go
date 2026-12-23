package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/ed448"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/x448"
)

const defaultGPGReply = 1 << 20

// GPGOptions says where a gpg-agent is.
type GPGOptions struct {
	// Socket is the path of the agent's socket. Empty means the socket of
	// HomeDir.
	Socket string
	// HomeDir is a GnuPG home directory, whose agent socket is looked for in
	// the places GnuPG puts it; see [DefaultGPGHome].
	HomeDir string
	// Dial, if set, opens the connection instead of Socket and HomeDir.
	Dial Dialer
	// NoForwardEnvironment keeps this process's terminal and display (GPG_TTY,
	// TERM, DISPLAY, XAUTHORITY, WAYLAND_DISPLAY and the locale) from the
	// agent. By default they are sent, so that its passphrase dialogue appears
	// where the program runs.
	NoForwardEnvironment bool
	// MaxReplyBytes bounds everything the agent sends on one connection. Zero
	// means 1 MiB.
	MaxReplyBytes int
	// Timeout bounds one operation, the time the user takes at a passphrase
	// dialogue included. Zero means 5 minutes.
	Timeout time.Duration
	// StandInSecret, of at least 16 octets, is used by [GPGRSAKey.Decrypt] in
	// place of the secret it otherwise derives from the key itself. Leave it
	// nil, except for keys on a smart card or token, from which no secret can
	// be derived: see [GPGRSAKey.Decrypt].
	StandInSecret []byte `json:"-"`
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (GPGOptions) String() string { return "agent.GPGOptions" }

// GoString does the same for %#v.
func (v GPGOptions) GoString() string { return v.String() }

// DefaultGPGHome returns GNUPGHOME, or ".gnupg" in the home directory.
func DefaultGPGHome() string {
	if h := os.Getenv("GNUPGHOME"); h != "" {
		return h
	}
	h, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(h, ".gnupg")
}

// GPG talks to a gpg-agent. It is safe for use by several goroutines.
type GPG struct{ opts GPGOptions }

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (GPG) String() string { return "agent.GPG" }

// GoString does the same for %#v.
func (v GPG) GoString() string { return v.String() }

// NewGPG returns a client. It does no I/O.
func NewGPG(o GPGOptions) *GPG {
	if o.MaxReplyBytes <= 0 {
		o.MaxReplyBytes = defaultGPGReply
	}
	if o.Timeout <= 0 {
		o.Timeout = 5 * time.Minute
	}
	return &GPG{o}
}

// socketDirectory names the directory GnuPG makes for a home other than the
// default one: "d." and the z-base-32 form of the first 15 octets of the SHA-1
// of the home's path.
func socketDirectory(home string) string {
	const alphabet = "ybndrfg8ejkmcpqxot1uwisza345h769"
	sum := sha1.Sum([]byte(home))
	out := []byte("d.")
	var bits, have uint32
	for _, b := range sum[:15] {
		bits, have = bits<<8|uint32(b), have+8
		for have >= 5 {
			have -= 5
			out = append(out, alphabet[bits>>have&31])
		}
	}
	return string(out)
}

// findSocket returns where the agent of a home listens. GnuPG uses a directory
// under /run when there is one, and the home itself when there is not.
func findSocket(home string) string {
	home = filepath.Clean(home)
	uid := os.Getuid()
	var places []string
	if uid >= 0 {
		isDefault := false
		if h, err := os.UserHomeDir(); err == nil {
			isDefault = home == filepath.Join(h, ".gnupg")
		}
		for _, run := range []string{"/run", "/var/run"} {
			dir := filepath.Join(run, "user", strconv.Itoa(uid), "gnupg")
			if !isDefault {
				dir = filepath.Join(dir, socketDirectory(home))
			}
			places = append(places, filepath.Join(dir, "S.gpg-agent"))
		}
	}
	for _, p := range places {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return filepath.Join(home, "S.gpg-agent")
}

// session opens a connection and reads the greeting.
func (g *GPG) session(ctx context.Context) (*assuan, error) {
	socket := g.opts.Socket
	if socket == "" && g.opts.HomeDir != "" {
		socket = findSocket(g.opts.HomeDir)
	}
	c, done, err := connect(ctx, socket, g.opts.Dial, g.opts.Timeout)
	if err != nil {
		return nil, err
	}
	a := &assuan{ctx: ctx, c: c, r: bufio.NewReaderSize(c, maxLine), close: done, budget: g.opts.MaxReplyBytes}
	line, err := a.line()
	if err == nil && !(len(line) >= 2 && string(line[:2]) == "OK") {
		err = fail(Protocol)
	}
	if err == nil && !g.opts.NoForwardEnvironment {
		err = a.forwardEnvironment()
	}
	if err != nil {
		done()
		return nil, err
	}
	return a, nil
}

func (a *assuan) forwardEnvironment() error {
	locale := os.Getenv("LC_ALL")
	if locale == "" {
		locale = os.Getenv("LANG")
	}
	for _, o := range [][2]string{
		{"ttyname", os.Getenv("GPG_TTY")}, {"ttytype", os.Getenv("TERM")}, {"display", os.Getenv("DISPLAY")},
		{"xauthority", os.Getenv("XAUTHORITY")}, {"putenv=WAYLAND_DISPLAY", os.Getenv("WAYLAND_DISPLAY")},
		{"lc-ctype", locale}, {"lc-messages", locale},
	} {
		if o[1] == "" || len(o[1]) > 500 || strings.ContainsAny(o[1], "\r\n\x00") {
			continue
		}
		// An agent may refuse an option it does not know.
		if _, err := a.command("OPTION "+o[0]+"="+o[1], nil); err != nil {
			if e, ok := err.(*Error); !ok || e.Code == 0 {
				return err
			}
		}
	}
	return nil
}

// GPGKeyInfo is a key a gpg-agent holds.
type GPGKeyInfo struct {
	// Keygrip names the key: 40 upper-case hexadecimal digits.
	Keygrip string
	// Protected says that using the key takes a passphrase.
	Protected bool
}

// Keys lists the keys the agent holds.
func (g *GPG) Keys(ctx context.Context) ([]GPGKeyInfo, error) {
	a, err := g.session(ctx)
	if err != nil {
		return nil, err
	}
	defer a.close()
	return a.keys()
}

func (a *assuan) keys() ([]GPGKeyInfo, error) {
	r, err := a.command("KEYINFO --list", nil)
	if err != nil {
		return nil, err
	}
	out := []GPGKeyInfo{}
	for _, s := range r.status {
		// KEYINFO grip type serialno idstr cached protection ...
		f := strings.Fields(s)
		if len(f) == 0 || f[0] != "KEYINFO" {
			continue
		}
		if len(f) < 7 || !isKeygrip(f[1]) {
			return nil, fail(Protocol)
		}
		out = append(out, GPGKeyInfo{Keygrip: f[1], Protected: f[6] == "P"})
	}
	return out, nil
}

func isKeygrip(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 20
}

// missing gives the error for a refused READKEY. What an agent answers there
// for a key it does not hold differs between versions (some say "invalid value
// passed to IPC"), so it is asked with HAVEKEY, whose documented answer is "no
// secret key" (GnuPG manual, "Check whether a key is available"). Any other
// answer leaves the refusal as it was.
func (a *assuan) missing(grip string, refused error) error {
	var e *Error
	if !errors.As(refused, &e) || e.Reason != Refused {
		return refused
	}
	_, err := a.command("HAVEKEY "+grip, nil)
	var none *Error
	if errors.As(err, &none) && none.Reason == KeyNotFound {
		return none
	}
	return refused
}

// readKey returns the public key of a keygrip.
func (a *assuan) readKey(grip string) (crypto.PublicKey, error) {
	r, err := a.command("READKEY "+grip, nil)
	if err != nil {
		return nil, err
	}
	s, err := parseSexp(r.data)
	if err != nil {
		return nil, err
	}
	if s.name() != "public-key" || len(s.list) < 2 {
		return nil, fail(Protocol)
	}
	key := s.list[1]
	switch key.name() {
	case "rsa":
		n, ok1 := key.value("n")
		e, ok2 := key.value("e")
		if !ok1 || !ok2 {
			return nil, fail(Protocol)
		}
		modulus := new(big.Int).SetBytes(n) // public
		exponent := new(big.Int).SetBytes(e)
		if modulus.BitLen() < 1024 || modulus.BitLen() > 16384 || exponent.BitLen() > 31 || exponent.Int64() < 3 {
			return nil, fail(Algorithm)
		}
		return &rsa.PublicKey{N: modulus, E: int(exponent.Int64())}, nil
	case "ecc":
		curve, ok1 := key.value("curve")
		q, ok2 := key.value("q")
		if !ok1 || !ok2 {
			return nil, fail(Protocol)
		}
		return eccKey(string(curve), q)
	}
	return nil, fail(Algorithm)
}

// eccKey reads a point as libgcrypt names its curve. The result is an
// *ecdsa.PublicKey, *brainpool.PublicKey, ed25519.PublicKey, ed448.PublicKey,
// *ecdh.PublicKey (X25519) or *x448.PublicKey.
func eccKey(curve string, q []byte) (crypto.PublicKey, error) {
	bad := fail(Protocol)
	// GnuPG marks a native point of the Montgomery and Edwards curves with 0x40.
	native := func(size int) []byte {
		if len(q) == size+1 && q[0] == 0x40 {
			return q[1:]
		}
		return q
	}
	nist := func(c elliptic.Curve, ec ecdh.Curve) (crypto.PublicKey, error) {
		p, err := ec.NewPublicKey(q)
		if err != nil {
			return nil, bad
		}
		der, err := x509.MarshalPKIXPublicKey(p)
		if err != nil {
			return nil, bad
		}
		k, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			return nil, bad
		}
		return k, nil
	}
	var out crypto.PublicKey
	var err error
	switch curve {
	case "NIST P-256":
		return nist(elliptic.P256(), ecdh.P256())
	case "NIST P-384":
		return nist(elliptic.P384(), ecdh.P384())
	case "NIST P-521":
		return nist(elliptic.P521(), ecdh.P521())
	case "brainpoolP256r1":
		out, err = brainpool.NewPublicKey(brainpool.P256r1(), q)
	case "brainpoolP384r1":
		out, err = brainpool.NewPublicKey(brainpool.P384r1(), q)
	case "brainpoolP512r1":
		out, err = brainpool.NewPublicKey(brainpool.P512r1(), q)
	case "Ed25519":
		p := native(ed25519.PublicKeySize)
		if len(p) != ed25519.PublicKeySize {
			return nil, bad
		}
		return ed25519.PublicKey(append([]byte(nil), p...)), nil
	case "Ed448":
		p := native(ed448.PublicKeySize)
		if len(p) != ed448.PublicKeySize {
			return nil, bad
		}
		return ed448.PublicKey(append([]byte(nil), p...)), nil
	case "Curve25519":
		out, err = ecdh.X25519().NewPublicKey(native(32))
	case "X448":
		out, err = x448.NewPublicKey(native(56))
	default:
		return nil, fail(Algorithm)
	}
	if err != nil {
		return nil, bad
	}
	return out, nil
}

// Key returns the agent's key of the given keygrip, as one of *[GPGRSAKey],
// *[GPGECKey], *[GPGEdKey] and *[GPGXKey] according to what it can do. ctx
// applies to everything done with it.
func (g *GPG) Key(ctx context.Context, keygrip string) (crypto.PrivateKey, error) {
	keygrip = strings.ToUpper(keygrip)
	if !isKeygrip(keygrip) {
		return nil, fail(Argument)
	}
	a, err := g.session(ctx)
	if err != nil {
		return nil, err
	}
	defer a.close()
	pub, err := a.readKey(keygrip)
	if err != nil {
		return nil, a.missing(keygrip, err)
	}
	return g.key(ctx, keygrip, pub)
}

func (g *GPG) key(ctx context.Context, grip string, pub crypto.PublicKey) (crypto.PrivateKey, error) {
	k := gpgKey{gpg: g, ctx: ctx, grip: grip, public: pub}
	switch pub.(type) {
	case *rsa.PublicKey:
		return &GPGRSAKey{gpgKey: k, secret: new(standInCache)}, nil
	case *ecdsa.PublicKey, *brainpool.PublicKey:
		return &GPGECKey{k}, nil
	case ed25519.PublicKey, ed448.PublicKey:
		return &GPGEdKey{k}, nil
	case *ecdh.PublicKey, *x448.PublicKey:
		return &GPGXKey{k}, nil
	}
	return nil, fail(Algorithm)
}

// Find returns the agent's key whose public key equals pub, as [GPG.Key] does.
func (g *GPG) Find(ctx context.Context, pub crypto.PublicKey) (crypto.PrivateKey, error) {
	want, ok := pub.(interface{ Equal(crypto.PublicKey) bool })
	if !ok {
		return nil, fail(Argument)
	}
	a, err := g.session(ctx)
	if err != nil {
		return nil, err
	}
	defer a.close()
	list, err := a.keys()
	if err != nil {
		return nil, err
	}
	for _, info := range list {
		got, err := a.readKey(info.Keygrip)
		if err != nil {
			// The agent may hold keys of kinds not read here.
			if e, ok := err.(*Error); ok && (e.Reason == Algorithm || e.Code != 0) {
				continue
			}
			return nil, err
		}
		if want.Equal(got) {
			return g.key(ctx, info.Keygrip, got)
		}
	}
	return nil, fail(KeyNotFound)
}

type gpgKey struct {
	gpg    *GPG
	ctx    context.Context
	grip   string
	public crypto.PublicKey
}

// Public returns the public key.
func (k *gpgKey) Public() crypto.PublicKey { return k.public }

// Keygrip returns the name the agent knows the key by.
func (k *gpgKey) Keygrip() string { return k.grip }

type standInCache struct {
	mu     sync.Mutex
	secret []byte
}

// gcryHash is libgcrypt's number of a hash.
func gcryHash(h crypto.Hash) int {
	switch h {
	case crypto.SHA1:
		return 2
	case crypto.SHA256:
		return 8
	case crypto.SHA384:
		return 9
	case crypto.SHA512:
		return 10
	case crypto.SHA224:
		return 11
	}
	return 0
}

// pksign signs a digest, or with hash 0 the message itself, and returns the
// (sig-val) list of the algorithm.
func (k *gpgKey) pksign(hash crypto.Hash, input []byte, algorithm string) (*sexp, error) {
	var sethash string
	var inquiries map[string][]byte
	switch {
	case hash != 0:
		sethash = "SETHASH " + strconv.Itoa(gcryHash(hash)) + " " + strings.ToUpper(hex.EncodeToString(input))
	default:
		sethash = "SETHASH --inquire"
		inquiries = map[string][]byte{"TBSDATA": input}
	}
	a, err := k.gpg.session(k.ctx)
	if err != nil {
		return nil, err
	}
	defer a.close()
	if _, err := a.command("SIGKEY "+k.grip, nil); err != nil {
		return nil, err
	}
	r, err := a.command(sethash, inquiries)
	if err != nil {
		return nil, err
	}
	// The agent says how much it takes in an inquiry, and cuts off the rest.
	for _, s := range r.status {
		if v, ok := strings.CutPrefix(s, "INQUIRE_MAXLEN "); ok {
			if n, err := strconv.Atoi(v); err == nil && len(input) > n {
				return nil, fail(Limit)
			}
		}
	}
	if r, err = a.command("PKSIGN", nil); err != nil {
		return nil, err
	}
	s, err := parseSexp(r.data)
	if err != nil {
		return nil, err
	}
	value := s.child(algorithm)
	if s.name() != "sig-val" || value == nil {
		return nil, fail(Protocol)
	}
	return value, nil
}

// decrypt asks for PKDECRYPT of an (enc-val) and returns the value. unpadded
// says that whoever holds the key, such as a smart card, has already removed
// the padding: the agent reports it with the status "PADDING 0" (GnuPG manual,
// "Decrypting a session key").
// An error from before the ciphertext is sent matches ErrKeyUnavailable: what
// failed by then depends on the agent, the key and the context only.
func (k *gpgKey) decrypt(encrypted []byte) (value []byte, unpadded bool, err error) {
	if err := k.ctx.Err(); err != nil {
		return nil, false, errs.Unattempted(err)
	}
	a, err := k.gpg.session(k.ctx)
	if err != nil {
		return nil, false, errs.Unattempted(err)
	}
	defer a.close()
	if _, err := a.command("SETKEY "+k.grip, nil); err != nil {
		return nil, false, errs.Unattempted(err)
	}
	// From here the ciphertext may have been decrypted: no error says otherwise,
	// even one of the caller's own connection.
	r, err := a.command("PKDECRYPT", map[string][]byte{"CIPHERTEXT": encrypted})
	if err != nil {
		return nil, false, errs.Attempted(err)
	}
	defer clear(r.data)
	// The agent ends this expression, unlike the others, with a NUL.
	s, err := parseSexp(bytes.TrimSuffix(r.data, []byte{0}))
	if err != nil {
		return nil, false, err
	}
	// The reply is the one pair (value <octets>), some versions with a NUL after.
	if s.name() != "value" || len(s.list) != 2 || s.list[1].list != nil {
		return nil, false, fail(Protocol)
	}
	return append([]byte(nil), s.list[1].atom...), slices.Contains(r.status, "PADDING 0"), nil
}

// encValue builds (enc-val (algorithm (name value))).
func encValue(algorithm, name string, value []byte) []byte {
	out := append(atom([]byte("("), []byte("enc-val")), '(')
	out = append(atom(out, []byte(algorithm)), '(')
	out = atom(atom(out, []byte(name)), value)
	return append(out, ")))"...)
}
