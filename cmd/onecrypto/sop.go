package main

// The stateless OpenPGP command line: dispatch, options, input, output and
// exit statuses (draft-dkg-openpgp-stateless-cli 4, 6, 7 and 8).

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

// The exit statuses (draft 8).
const (
	exitFailure                = 1
	exitNoSignature            = 3
	exitUnsupportedAlgorithm   = 13
	exitCertCannotEncrypt      = 17
	exitMissingArgument        = 19
	exitIncompleteVerification = 23
	exitCannotDecrypt          = 29
	exitPasswordNotReadable    = 31
	exitUnsupportedOption      = 37
	exitBadData                = 41
	exitExpectedText           = 53
	exitOutputExists           = 59
	exitMissingInput           = 61
	exitKeyProtected           = 67
	exitUnsupportedSubcommand  = 69
	exitUnsupportedPrefix      = 71
	exitAmbiguousInput         = 73
	exitKeyCannotSign          = 79
	exitIncompatibleOptions    = 83
	exitUnsupportedProfile     = 89
	exitPrimaryKeyBad          = 103
	exitNoUserID               = 107
	exitKeyCannotCertify       = 109
)

// maxHeld bounds what is held in memory of one input.
const maxHeld = 1 << 30

// failure is an error with the exit status it gives.
type failure struct {
	status int
	msg    string
}

func (f *failure) Error() string { return f.msg }

func fail(status int, format string, a ...any) error {
	return &failure{status, fmt.Sprintf(format, a...)}
}

// as gives err the exit status, unless it has one.
func as(status int, err error) error {
	var f *failure
	if err == nil || errors.As(err, &f) {
		return err
	}
	return &failure{status, err.Error()}
}

// option says whether a subcommand's option takes a value, and may repeat.
type option uint8

const (
	flag option = iota
	single
	repeated
)

type subcommand struct {
	// verification marks those of the sopv subset.
	verification bool
	options      map[string]option
	run          func(*invocation) error
}

var subcommands = map[string]subcommand{}

// invocation is one subcommand being run.
type invocation struct {
	ctx    context.Context
	env    *environment
	values map[string][]string
	args   []string
}

func (in *invocation) has(name string) bool { return in.values[name] != nil }

func (in *invocation) value(name, fallback string) string {
	if v := in.values[name]; v != nil {
		return v[0]
	}
	return fallback
}

func init() {
	commands["sop"] = func(ctx context.Context, env *environment, args []string) int { return sop(ctx, env, args, false) }
	commands["sopv"] = func(ctx context.Context, env *environment, args []string) int { return sop(ctx, env, args, true) }
}

func sop(ctx context.Context, env *environment, args []string, verifyOnly bool) int {
	err := dispatch(ctx, env, args, verifyOnly)
	if err == nil {
		return 0
	}
	fmt.Fprintln(env.stderr, "sop:", err)
	var f *failure
	switch {
	case errors.As(err, &f):
		return f.status
	case errors.Is(err, onecrypto.ErrFormat):
		return exitBadData
	}
	return exitFailure
}

func dispatch(ctx context.Context, env *environment, args []string, verifyOnly bool) error {
	// --debug may come anywhere before "--"; there is nothing more to say.
	for i := 0; i < len(args) && args[i] != "--"; i++ {
		if args[i] == "--debug" {
			args = slices.Delete(slices.Clone(args), i, i+1)
			i--
		}
	}
	if len(args) == 0 {
		return fail(exitMissingArgument, "no subcommand")
	}
	c, ok := subcommands[args[0]]
	if !ok || verifyOnly && !c.verification {
		return fail(exitUnsupportedSubcommand, "unsupported subcommand %q", args[0])
	}
	in := &invocation{ctx: ctx, env: env, values: map[string][]string{}}
	options := true
	for _, a := range args[1:] {
		if !options || !strings.HasPrefix(a, "--") {
			in.args = append(in.args, a)
			continue
		}
		if a == "--" {
			options = false
			continue
		}
		name, value, hasValue := strings.Cut(a[2:], "=")
		if name == "verify-out" && args[0] == "decrypt" {
			fmt.Fprintln(env.stderr, "sop: --verify-out is deprecated, use --verifications-out")
			name = "verifications-out"
		}
		kind, ok := c.options[name]
		switch {
		case !ok:
			return fail(exitUnsupportedOption, "unsupported option --%s", name)
		case (kind != flag) != hasValue:
			return fail(exitUnsupportedOption, "--%s: a value is %s", name, map[bool]string{true: "not taken", false: "required, as --option=value"}[kind == flag])
		case kind != repeated && in.values[name] != nil:
			return fail(exitIncompatibleOptions, "--%s given twice", name)
		}
		in.values[name] = append(in.values[name], value)
	}
	return c.run(in)
}

func (in *invocation) path(name string) string {
	if in.env.dir == "" || filepath.IsAbs(name) {
		return name
	}
	return filepath.Join(in.env.dir, name)
}

// descriptor opens the file descriptor an "@FD:" designator names.
func descriptor(name string) (*os.File, error) {
	n, err := strconv.ParseUint(strings.TrimPrefix(name, "@FD:"), 10, 31)
	if err != nil {
		return nil, fail(exitUnsupportedPrefix, "bad file descriptor in %q", name)
	}
	return os.NewFile(uintptr(n), name), nil
}

func readLimited(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxHeld+1))
	if err == nil && len(b) > maxHeld {
		err = fail(exitFailure, "input larger than %d octets", maxHeld)
	}
	return b, err
}

// input reads an indirect input (draft 7): a file, "@ENV:" or "@FD:".
func (in *invocation) input(name string) ([]byte, error) {
	if strings.HasPrefix(name, "@") {
		if _, err := os.Stat(in.path(name)); err == nil {
			return nil, fail(exitAmbiguousInput, "%q is both a designator and a file", name)
		}
		if v, ok := strings.CutPrefix(name, "@ENV:"); ok {
			if value, ok := in.env.getenv(v); ok {
				return []byte(value), nil
			}
			return nil, fail(exitMissingInput, "no environment variable %s", v)
		}
		if strings.HasPrefix(name, "@FD:") {
			f, err := descriptor(name)
			if err != nil {
				return nil, err
			}
			defer f.Close()
			b, err := readLimited(f)
			return b, as(exitMissingInput, err)
		}
		return nil, fail(exitUnsupportedPrefix, "unsupported designator %q", name)
	}
	f, err := os.Open(in.path(name))
	if err != nil {
		return nil, fail(exitMissingInput, "%v", err)
	}
	defer f.Close()
	b, err := readLimited(f)
	return b, as(exitMissingInput, err)
}

// checkOutput refuses an output that cannot be written, before any work.
func (in *invocation) checkOutput(name string) error {
	if strings.HasPrefix(name, "@") {
		if strings.HasPrefix(name, "@FD:") {
			return nil
		}
		return fail(exitUnsupportedPrefix, "%q cannot be written", name)
	}
	if _, err := os.Lstat(in.path(name)); !errors.Is(err, fs.ErrNotExist) {
		return fail(exitOutputExists, "%s exists", name)
	}
	return nil
}

// output writes an indirect output, never over a file that exists. The files
// hold session keys and verdicts, so only their owner may read them.
func (in *invocation) output(name string, data []byte) error {
	if err := in.checkOutput(name); err != nil {
		return err
	}
	var f *os.File
	var err error
	if strings.HasPrefix(name, "@FD:") {
		f, err = descriptor(name)
	} else {
		f, err = os.OpenFile(in.path(name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	}
	if err != nil {
		return as(exitOutputExists, err)
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Close())
}

// data reads all of standard input.
func (in *invocation) data() ([]byte, error) { return readLimited(in.env.stdin) }

// write writes OpenPGP material to w, in armor unless --no-armor was given.
func (in *invocation) write(w io.Writer, blockType string, legacy bool, data []byte) error {
	if in.has("no-armor") {
		_, err := w.Write(data)
		return err
	}
	// The checksum of RFC 4880 is for readers of that age, which reject some
	// blocks without it.
	a, err := packet.NewArmorWriter(w, blockType, &packet.ArmorWriterOptions{Checksum: legacy})
	if err != nil {
		return err
	}
	if _, err := a.Write(data); err != nil {
		return err
	}
	return a.Close()
}

// writeCerts writes certificates or keys as one block.
func (in *invocation) writeCerts(blockType string, list openpgp.Keyring) error {
	var b bytes.Buffer
	legacy := false
	for _, c := range list {
		legacy = legacy || c.Primary.Version() < 6
		write := c.WriteTo
		if blockType == packet.ArmorPrivateKey {
			write = c.WriteSecretTo
		}
		if _, err := write(&b); err != nil {
			return err
		}
	}
	return in.write(in.env.stdout, blockType, legacy, b.Bytes())
}

func parseKeyring(data []byte, secret bool) (openpgp.Keyring, error) {
	ring, err := openpgp.ParseCertificates(data, policy.Limits{})
	if err != nil {
		return nil, as(exitBadData, err)
	}
	for _, c := range ring {
		if c.HasSecret() != secret {
			if secret {
				return nil, fail(exitBadData, "a certificate where a secret key was expected")
			}
			return nil, fail(exitBadData, "a secret key where a certificate was expected")
		}
	}
	return ring, nil
}

// certs reads the CERTS arguments.
func (in *invocation) certs(names []string) (openpgp.Keyring, error) {
	var out openpgp.Keyring
	for _, name := range names {
		data, err := in.input(name)
		if err != nil {
			return nil, err
		}
		ring, err := parseKeyring(data, false)
		if err != nil {
			return nil, err
		}
		out = append(out, ring...)
	}
	return out, nil
}

// keys reads the KEYS arguments.
func (in *invocation) keys(names []string) (openpgp.Keyring, error) {
	var out openpgp.Keyring
	for _, name := range names {
		data, err := in.input(name)
		if err != nil {
			return nil, err
		}
		ring, err := parseKeyring(data, true)
		if err != nil {
			return nil, err
		}
		out = append(out, ring...)
	}
	return out, nil
}

// passwords reads the values of a PASSWORD option for opening what exists:
// each as given and, when it ends in white space, without it (draft 11.8.2).
func (in *invocation) passwords(option string) ([][]byte, error) {
	var out [][]byte
	for _, name := range in.values[option] {
		p, err := in.input(name)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
		if t := bytes.TrimRightFunc(p, unicode.IsSpace); len(t) != len(p) {
			out = append(out, t)
		}
	}
	return out, nil
}

// newPassword reads a PASSWORD that something is to be locked with (draft
// 11.8.1): text, without white space at the end.
func (in *invocation) newPassword(name string) ([]byte, error) {
	p, err := in.input(name)
	if err != nil {
		return nil, err
	}
	p = bytes.TrimRightFunc(p, unicode.IsSpace)
	if r, _ := utf8.DecodeRune(p); len(p) == 0 || !utf8.Valid(p) || unicode.IsSpace(r) {
		return nil, fail(exitPasswordNotReadable, "the password is not readable text")
	}
	return p, nil
}

// unlock takes the protection off the keys that the passwords open and returns
// how many stay locked.
func unlock(ring openpgp.Keyring, passwords [][]byte) (locked int, err error) {
	for _, c := range ring {
		n, err := c.RemovePassphrases(passwords...)
		if err != nil {
			return 0, err
		}
		locked += n
	}
	return locked, nil
}

// date reads a DATE (draft 6.1); "-", where allowed, is the zero time.
func (in *invocation) date(option string, fallback time.Time, unbounded bool) (time.Time, error) {
	s := in.value(option, "")
	switch {
	case !in.has(option):
		return fallback, nil
	case s == "now":
		return time.Now(), nil
	case s == "-" && unbounded:
		return time.Time{}, nil
	}
	for _, layout := range []string{time.RFC3339, "20060102T150405Z0700", "2006-01-02T15:04:05Z0700"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fail(exitUnsupportedOption, "--%s: not a date: %q", option, s)
}
