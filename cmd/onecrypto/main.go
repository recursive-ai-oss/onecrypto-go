// Command onecrypto is the command line of the onecrypto library:
//
//	onecrypto scan     lists cryptographic assets and says which to replace
//	onecrypto fix      moves them to post-quantum algorithms
//	onecrypto pgp      asks the OpenPGP web of trust about user IDs
//	onecrypto sop      the stateless OpenPGP command line
//	onecrypto sopv     its verification-only subset
//	onecrypto version  says which version this is
//
// Each explains itself with -help, sop with the subcommands of
// draft-dkg-openpgp-stateless-cli:
//
//	onecrypto scan -cbom out.cdx.json -fail-on high ./certs
//	onecrypto fix reissue -ca ca.pem -ca-key ca.key -apply web.pem
//	onecrypto pgp authenticate -root FINGERPRINT certs.pgp
//	onecrypto sop sign alice.key < message > message.sig
//
// Run under the name sop or sopv, the program is that command.
//
// sop decryption and the verification of inline signatures write nothing until
// the data has been checked, so they hold it in memory, up to 1 GiB.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
)

// environment is what a command reads and writes besides the files it is
// given, so that tests can run commands in the process.
type environment struct {
	stdin          io.Reader
	stdout, stderr io.Writer
	getenv         func(string) (string, bool)
	// dir is where relative file names are resolved; empty for the working
	// directory.
	dir string
}

// A command gets the arguments after its name and returns the exit status.
type command func(ctx context.Context, env *environment, args []string) int

var commands = map[string]command{"version": versionCommand}

// versionCommand prints the module version the program was built from.
func versionCommand(_ context.Context, env *environment, args []string) int {
	if len(args) > 0 {
		fmt.Fprintln(env.stderr, "usage: onecrypto version")
		if args[0] == "-help" || args[0] == "--help" || args[0] == "-h" {
			return exitOK
		}
		return exitUsage
	}
	v := "(devel)"
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		v = info.Main.Version
	}
	fmt.Fprintln(env.stdout, "onecrypto", v, runtime.Version())
	return exitOK
}

func run(ctx context.Context, env *environment, name string, args []string) int {
	if c, ok := commands[name]; ok {
		return c(ctx, env, args)
	}
	if len(args) > 0 {
		if c, ok := commands[args[0]]; ok {
			return c(ctx, env, args[1:])
		}
	}
	fmt.Fprintln(env.stderr, "usage: onecrypto scan|fix|pgp|sop|sopv|version [arguments]; each takes -help, sop its subcommands")
	return exitUnsupportedSubcommand
}

func main() {
	env := &environment{stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr, getenv: os.LookupEnv}
	name := strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe")
	os.Exit(run(context.Background(), env, name, os.Args[1:]))
}
