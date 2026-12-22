package main

// What scan, fix and pgp share: flags, exit statuses, printing text that comes
// from files, and reading and writing them.

import (
	"errors"
	stdflag "flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// The exit statuses of scan, fix and pgp. The sop command has its own.
const (
	exitOK = 0
	// exitFound is a finding at the level asked about, a fix refused or a
	// binding not authenticated.
	exitFound = 1
	// exitUsage is bad arguments, or input or output that cannot be used.
	exitUsage = 2
)

// options are the flags of one command.
type options struct {
	*stdflag.FlagSet
	env   *environment
	name  string
	usage string
}

func newOptions(env *environment, name, usage string) *options {
	o := &options{stdflag.NewFlagSet(name, stdflag.ContinueOnError), env, name, usage}
	// Errors are reported in one line, by fail.
	o.SetOutput(io.Discard)
	return o
}

// parse reads flags and operands in any order, up to "--". done reports that
// the command has nothing more to do and status is what it returns.
func (o *options) parse(args []string) (operands []string, status int, done bool) {
	for {
		err := o.Parse(args)
		if errors.Is(err, stdflag.ErrHelp) {
			fmt.Fprintf(o.env.stdout, "%s\nFlags:\n", o.usage)
			o.SetOutput(o.env.stdout)
			o.PrintDefaults()
			return nil, exitOK, true
		}
		if err != nil {
			return nil, o.badUsage(err.Error()), true
		}
		rest := o.Args()
		if n := len(args) - len(rest); n > 0 && args[n-1] == "--" {
			return append(operands, rest...), 0, false
		}
		if len(rest) == 0 {
			return operands, 0, false
		}
		operands, args = append(operands, rest[0]), rest[1:]
	}
}

// fail writes one line to standard error and returns status.
func (o *options) fail(status int, message string) int {
	fmt.Fprintf(o.env.stderr, "onecrypto %s: %s\n", o.name, visible(message))
	return status
}

func (o *options) badUsage(message string) int {
	return o.fail(exitUsage, message+" (run 'onecrypto "+o.name+" -help')")
}

// path resolves a file name given on the command line.
func (e *environment) path(name string) string {
	if name == "" || e.dir == "" || filepath.IsAbs(name) {
		return name
	}
	return filepath.Join(e.dir, name)
}

// visible makes text that may come from a file or a server safe to print on a
// line: nothing in it can move a terminal's cursor or start a new line.
func visible(s string) string {
	if strings.IndexFunc(s, func(r rune) bool { return !strconv.IsPrint(r) }) < 0 {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if strconv.IsPrint(r) {
			b.WriteRune(r)
		} else {
			q := strconv.QuoteRune(r)
			b.WriteString(q[1 : len(q)-1])
		}
	}
	return b.String()
}

// list is a flag that may be given several times.
type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

// parseTime reads an RFC 3339 time or a date, which means its start in UTC.
// The empty string is the zero time.
func parseTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	for _, layout := range []string{time.RFC3339, time.DateOnly} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, errors.New("-at takes a time like 2026-01-31T12:00:00Z or a date")
}

// maxPassword bounds a password file.
const maxPassword = 64 << 10

// password reads a password from the file a flag names, without the line end a
// text editor puts after it. No name means no password.
func (e *environment) password(name string) ([]byte, error) {
	if name == "" {
		return nil, nil
	}
	b, err := e.read(name, maxPassword)
	if err != nil {
		return nil, err
	}
	if n := len(b); n > 0 && b[n-1] == '\n' {
		b = b[:n-1]
		if n := len(b); n > 0 && b[n-1] == '\r' {
			b = b[:n-1]
		}
	}
	// An empty one would leave a new key unprotected.
	if len(b) == 0 {
		return nil, fmt.Errorf("%s holds no password", name)
	}
	return b, nil
}

func (e *environment) read(name string, limit int64) ([]byte, error) {
	f, err := os.Open(e.path(name))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = fmt.Errorf("%s is larger than %d octets", name, limit)
	}
	return b, err
}

// writeFile writes what write produces to a new file. An existing file is
// replaced only when asked, in one step, and keeps its permissions.
func (e *environment) writeFile(name string, overwrite bool, write func(io.Writer) error) (err error) {
	path := e.path(name)
	if !overwrite {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("%s exists; give -overwrite to replace it", name)
		}
		if err != nil {
			return err
		}
		if err = errors.Join(write(f), f.Close()); err != nil {
			os.Remove(path)
		}
		return err
	}
	mode := fs.FileMode(0o644)
	switch info, err := os.Stat(path); {
	case err == nil && !info.Mode().IsRegular():
		return fmt.Errorf("%s is not a regular file", name)
	case err == nil:
		mode = info.Mode().Perm()
	case !errors.Is(err, fs.ErrNotExist):
		return err
	}
	// The temporary file is private until it has the mode of the one it
	// replaces.
	f, err := os.CreateTemp(filepath.Dir(path), ".onecrypto-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(f.Name())
		}
	}()
	if err = write(f); err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if err == nil {
		err = f.Close()
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	return err
}
