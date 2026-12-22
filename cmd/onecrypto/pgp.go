package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/gnupg"
	"recursiveai.org/go/onecrypto/policy"
)

func init() { commands["pgp"] = pgp }

const pgpUsage = `usage: onecrypto pgp authenticate -root FINGERPRINT... [flags] file...

Asks the OpenPGP web of trust how far the roots vouch that each user ID
belongs to its key. The certificates, armored or binary, come from the files,
and nothing is fetched or read from a keyring. Every user ID of every
certificate that is not a root is judged, or with -userid that one alone.

For each it prints the trust that reaches it, 120 being full, the chains of
certifications that carry it, and why it falls short.

Exit status: 0 every binding judged is authenticated, 1 one is not or there is
none, 2 bad usage or unreadable input.
`

// maxCertificateFile bounds one file of certificates.
const maxCertificateFile = 64 << 20

func pgp(_ context.Context, env *environment, args []string) int {
	o := newOptions(env, "pgp", pgpUsage)
	var rootList list
	o.Var(&rootList, "root", "`fingerprint` of a key trusted without limit (repeatable)")
	userID := o.String("userid", "", "judge only this user `ID`")
	at := o.String("at", "", "judge at this `time` (default now)")
	operands, status, done := o.parse(args)
	if done {
		return status
	}
	if len(operands) < 2 || operands[0] != "authenticate" || len(rootList) == 0 {
		return o.badUsage("want authenticate, -root and files of certificates")
	}
	when, err := parseTime(*at)
	if err != nil {
		return o.badUsage(err.Error())
	}
	isRoot := map[string]bool{}
	var roots [][]byte
	for _, r := range rootList {
		b, err := hex.DecodeString(strings.ReplaceAll(r, " ", ""))
		// A version 4 fingerprint, or a version 5 or 6 one.
		if err != nil || len(b) != 20 && len(b) != 32 {
			return o.badUsage("-root takes a fingerprint of 40 or 64 hexadecimal digits")
		}
		roots, isRoot[string(b)] = append(roots, b), true
	}
	var certs openpgp.Keyring
	for _, name := range operands[1:] {
		data, err := env.read(name, maxCertificateFile)
		if err != nil {
			return o.fail(exitUsage, err.Error())
		}
		found, err := openpgp.ParseCertificates(data, policy.Limits{})
		if err == nil && len(found) == 0 {
			err = fmt.Errorf("no certificate")
		}
		if err != nil {
			return o.fail(exitUsage, name+": "+err.Error())
		}
		certs = append(certs, found...)
	}
	network, err := gnupg.NewNetwork(certs, &gnupg.NetworkOptions{Time: when})
	if err != nil {
		return o.fail(exitUsage, err.Error())
	}

	judged, failed := 0, false
	// Copies of one certificate are judged once.
	seen := map[string]bool{}
	for _, c := range certs {
		fp := c.Fingerprint()
		if isRoot[string(fp)] {
			continue
		}
		for _, u := range c.UserIDs {
			key := string(fp) + u.ID
			if seen[key] || *userID != "" && u.ID != *userID {
				continue
			}
			seen[key] = true
			answer, err := network.Authenticate(roots, fp, u.ID, 0)
			if err != nil {
				return o.fail(exitUsage, err.Error())
			}
			judged++
			level := "authenticated"
			switch {
			case answer.Authenticated:
			case answer.Amount > 0:
				level, failed = "partial", true
			default:
				level, failed = "not authenticated", true
			}
			fmt.Fprintf(env.stdout, "%X %s: %s, amount %d of 120\n", fp, quoted(u.ID), level, answer.Amount)
			for _, p := range answer.Paths {
				fmt.Fprintf(env.stdout, "  path carrying %d: ", p.Amount)
				for i, step := range p.Certifications {
					if i == 0 {
						fmt.Fprintf(env.stdout, "%X", step.Issuer)
					}
					fmt.Fprintf(env.stdout, " -> %X", step.Target)
				}
				fmt.Fprintln(env.stdout)
			}
			if answer.Reason != "" {
				fmt.Fprintf(env.stdout, "  because %s\n", answer.Reason)
			}
		}
	}
	if judged == 0 {
		return o.fail(exitFound, "no user ID to judge")
	}
	if failed {
		return exitFound
	}
	return exitOK
}

// quoted shows a user ID as it is when it is safe to print.
func quoted(id string) string {
	if visible(id) == id {
		return `"` + id + `"`
	}
	return strconv.Quote(id)
}
