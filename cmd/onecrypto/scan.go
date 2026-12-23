package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/inventory"
	"recursiveai.org/go/onecrypto/online"
)

func init() { commands["scan"] = scan }

const scanUsage = `usage: onecrypto scan [flags] [path...]

Lists the keys, certificates, signatures and encrypted data in files and
directories, and in the archives and mail inside them, and says which need
replacing. Nothing is modified, and nothing is contacted except the servers
-tls names.

Exit status:
  0  done
  1  a finding at or above -fail-on
  2  bad usage or a file that cannot be used; also, with -fail-on and no such
     finding, something that could not be read, which the report lists as
     "not read"
`

func scan(ctx context.Context, env *environment, args []string) int {
	o := newOptions(env, "scan", scanUsage)
	var servers list
	o.Var(&servers, "tls", "also probe the TLS `server`, host[:port] (repeatable)")
	osRoots := o.Bool("os-stores", false, "also list the operating system's trusted roots")
	asJSON := o.Bool("json", false, "print the report as JSON")
	cbom := o.String("cbom", "", "also write a CycloneDX 1.6 CBOM to `file`")
	markdown := o.String("report", "", "also write a Markdown report to `file`")
	overwrite := o.Bool("overwrite", false, "let -cbom and -report replace existing files")
	at := o.String("at", "", "judge expiry at this `time` (default now)")
	passwordFile := o.String("password-file", "", "open protected keys with the password in `file`")
	maxDepth := o.Int("max-depth", 8, "open containers nested at most this `deep`")
	maxExpanded := o.Int64("max-expanded", 2<<30, "take at most this many `octets` out of containers")
	follow := o.Bool("follow-symlinks", false, "follow symbolic links found in directories")
	failOn := o.String("fail-on", "", "exit 1 on a finding of this `severity` or above, 2 when something could not be read: info, low, medium or high")
	paths, status, done := o.parse(args)
	if done {
		return status
	}

	threshold := slices.Index([]string{"info", "low", "medium", "high"}, *failOn)
	when, err := parseTime(*at)
	switch {
	case err != nil:
		return o.badUsage(err.Error())
	case *failOn != "" && threshold < 0:
		return o.badUsage("-fail-on takes info, low, medium or high")
	case *maxDepth < 1 || *maxExpanded < 1:
		return o.badUsage("-max-depth and -max-expanded take positive numbers")
	case len(paths) == 0 && len(servers) == 0 && !*osRoots:
		return o.badUsage("nothing to scan")
	}
	type server struct {
		host string
		port int
	}
	var probe []server
	for _, s := range servers {
		host, port, err := hostPort(s)
		if err != nil {
			return o.badUsage(err.Error())
		}
		probe = append(probe, server{host, port})
	}
	password, err := env.password(*passwordFile)
	if err != nil {
		return o.fail(exitUsage, err.Error())
	}
	defer clear(password)

	// A path the caller names and that is not there is a mistake, not an
	// item that could not be read.
	resolved := make([]string, len(paths))
	for i, p := range paths {
		resolved[i] = env.path(p)
		if _, err := os.Stat(resolved[i]); err != nil {
			return o.fail(exitUsage, err.Error())
		}
	}
	options := &inventory.Options{Time: when, MaxDepth: *maxDepth, MaxExpanded: *maxExpanded,
		FollowSymlinks: *follow, Password: password}
	// With no paths the report starts empty and needs only its time.
	report := &inventory.Report{Time: when}
	if when.IsZero() {
		report.Time = time.Now()
	}
	if len(resolved) > 0 {
		if report, err = inventory.Scan(ctx, options, resolved...); err != nil {
			return o.fail(exitUsage, err.Error())
		}
	}
	if *osRoots {
		if err := report.AddSystemRoots(ctx); err != nil {
			return o.fail(exitUsage, err.Error())
		}
	}
	for _, s := range probe {
		probeTLS(ctx, report, s.host, s.port)
	}
	if err := ctx.Err(); err != nil {
		return o.fail(exitUsage, err.Error())
	}
	slices.SortStableFunc(report.Findings, func(a, b inventory.Finding) int { return int(b.Severity) - int(a.Severity) })

	for _, out := range []struct {
		name  string
		write func(io.Writer) error
	}{{*cbom, report.WriteCBOM}, {*markdown, report.WriteMarkdown}} {
		if out.name != "" {
			if err := env.writeFile(out.name, *overwrite, out.write); err != nil {
				return o.fail(exitUsage, err.Error())
			}
		}
	}
	if *asJSON {
		err = report.WriteJSON(env.stdout)
	} else {
		err = summary(env.stdout, report)
	}
	if err != nil {
		return o.fail(exitUsage, err.Error())
	}
	if threshold >= 0 {
		for _, f := range report.Findings {
			if int(f.Severity) >= threshold {
				return exitFound
			}
		}
		// A gate must not pass what it did not see.
		if n := len(report.Issues); n > 0 {
			return o.fail(exitUsage, fmt.Sprintf("%d items could not be read, so -fail-on cannot pass; the report lists them", n))
		}
	}
	return exitOK
}

// hostPort splits host[:port]; an IPv6 address with a port is in brackets.
func hostPort(s string) (string, int, error) {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		host, port = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"), "443"
		if strings.Contains(host, ":") && net.ParseIP(host) == nil {
			return "", 0, errors.New("-tls takes host[:port]")
		}
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || host == "" {
		return "", 0, errors.New("-tls takes host[:port]")
	}
	return host, n, nil
}

// probeTLS adds a server to the report, or why it could not be looked at.
func probeTLS(ctx context.Context, report *inventory.Report, host string, port int) {
	address := net.JoinHostPort(host, strconv.Itoa(port))
	found, err := (&online.TLSProbe{}).Probe(ctx, host, port)
	e := inventory.TLSEndpoint{Address: address, Preferred: found.Preferred, Certificates: found.Certificates}
	if found.Protocol != 0 {
		e.Protocol, e.CipherSuite = tls.VersionName(found.Protocol), tls.CipherSuiteName(found.CipherSuite)
	}
	for name, support := range found.Groups {
		if support == online.Supported {
			e.Groups = append(e.Groups, name)
		}
	}
	slices.Sort(e.Groups)
	if err != nil {
		report.Issues = append(report.Issues, inventory.Issue{Location: "tls://" + address,
			Kind: inventory.Unreadable, Detail: err.Error()})
	}
	if e.Protocol != "" || e.Preferred != "" || len(e.Groups) > 0 {
		report.AddTLSEndpoint(e)
	}
}

// summary prints the findings, gravest first, and what could not be read.
func summary(w io.Writer, r *inventory.Report) error {
	var b strings.Builder
	fmt.Fprintf(&b, "%d assets, %d findings, %d items not read\n", len(r.Assets), len(r.Findings), len(r.Issues))
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "%-6s %s: %s, %s", f.Severity, visible(f.Location), f.Reason, f.Verb)
		if f.Command != "" {
			fmt.Fprintf(&b, "\n       %s", visible(f.Command))
		}
		b.WriteByte('\n')
	}
	for _, i := range r.Issues {
		fmt.Fprintf(&b, "not read %s: %s: %s\n", visible(i.Location), i.Kind, visible(i.Detail))
	}
	_, err := io.WriteString(w, b.String())
	return err
}
