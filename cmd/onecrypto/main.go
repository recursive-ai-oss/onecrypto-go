// Command onecrypto is the command line of the onecrypto library. Each command
// lives in files of its own and registers itself. Today there are sop and
// sopv, the stateless OpenPGP command line of
// draft-dkg-openpgp-stateless-cli and its verification-only subset:
//
//	onecrypto sop generate-key 'Alice <alice@example.org>' > alice.key
//	onecrypto sop extract-cert < alice.key > alice.cert
//	onecrypto sop sign alice.key < message > message.sig
//
// Run under the name sop or sopv, the program is that command.
//
// Decryption and the verification of inline signatures write nothing until the
// data has been checked, so they hold it in memory, up to 1 GiB.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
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

var commands = map[string]command{}

func run(ctx context.Context, env *environment, name string, args []string) int {
	if c, ok := commands[name]; ok {
		return c(ctx, env, args)
	}
	if len(args) > 0 {
		if c, ok := commands[args[0]]; ok {
			return c(ctx, env, args[1:])
		}
	}
	fmt.Fprintln(env.stderr, "usage: onecrypto sop|sopv SUBCOMMAND [options]")
	return exitUnsupportedSubcommand
}

func main() {
	env := &environment{stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr, getenv: os.LookupEnv}
	name := strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe")
	os.Exit(run(context.Background(), env, name, os.Args[1:]))
}
