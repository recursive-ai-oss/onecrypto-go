package main

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"recursiveai.org/go/onecrypto/internal/pemutil"
	"recursiveai.org/go/onecrypto/inventory"
	"recursiveai.org/go/onecrypto/online"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/tsp"
)

func init() { commands["fix"] = fix }

// maxAnchors bounds a file of certificates to trust.
const maxAnchors = 1 << 20

// certificates reads the certificates of a PEM or DER file.
func (e *environment) certificates(name string) ([]*pkix.Certificate, error) {
	data, err := e.read(name, maxAnchors)
	if err != nil {
		return nil, err
	}
	var out []*pkix.Certificate
	for rest := pemutil.Text(data); ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if b.Type == "CERTIFICATE" {
			c, err := pkix.ParseCertificate(b.Bytes, nil)
			if err != nil {
				return nil, err
			}
			out = append(out, c)
		}
	}
	if out == nil {
		c, err := pkix.ParseCertificate(data, nil)
		if err != nil {
			return nil, fmt.Errorf("%s holds no certificate", name)
		}
		out = append(out, c)
	}
	return out, nil
}

const fixUsage = `usage: onecrypto fix reissue|re-sign|re-encrypt|rotate [flags] file
       onecrypto fix -from scan.json [flags]

Moves a certificate, key, signature or encrypted message to post-quantum
algorithms. Without -apply it only checks what it can and says what it would
write. The new files go beside the input as name.pq.ext, or where -out says;
no file is ever overwritten and the input is never changed.

-from runs every finding of a report that 'onecrypto scan -json' wrote. The
report names the files to be fixed, which are read with your keys and
passwords and may lie anywhere: use one you made and have looked at.

A message or PDF file is signed again only when you vouch for every one of its
signers: a -verify-cert that is the signer's certificate or that of the CA that
issued it, or -ca; for OpenPGP, the signer's certificate. A signer known only
through a CA needs a certificate for signing: the key usage, when present, has
digitalSignature or nonRepudiation, and the extended key usage, when present,
emailProtection, anyExtendedKeyUsage or document signing. Name the signer's own
certificate with -verify-cert to accept any other. An expired certificate is
reported, not refused. -force overrides all of this.

A PDF file keeps its old signatures and gets one more; -replace does not apply.
One that was changed after signing, or filled in or annotated after its last
signature, needs -force. -password-file also opens an encrypted PDF file.

-acme reissues a certificate by ordering one for the same DNS names and
addresses from an ACME authority, in place of -ca. Its http-01 challenges are
answered by writing below -acme-webroot, which -apply needs, as it needs
-agree-tos. Without -apply nothing is sent, and the report says what is missing. The key is the one -to or -policy
choose; when the authority does not certify it and -to was not given, ECDSA
P-256 is used and the report says so. The account key is not kept.

A new private key that replaces one which is not at hand, as when a certificate
is reissued, needs -new-passphrase-file, or -unencrypted-key to write it
unprotected.

-tsa takes a time-stamp from any authority whose token is correctly signed.
-tsa-ca also requires the authority's certificate to chain to the one given.

Targets: ml-dsa-44, ml-dsa-65, ml-dsa-87, ml-dsa-65-ed25519, ed25519,
ml-kem-512, ml-kem-768, ml-kem-1024, x25519-ml-kem-768, x448-ml-kem-1024.
Without -to the policy chooses.

Passwords are read from files, never from the command line.

Exit status: 0 everything ran, 1 something was refused, 2 bad usage.
`

func fix(ctx context.Context, env *environment, args []string) int {
	o := newOptions(env, "fix", fixUsage)
	var q inventory.Request
	var verify, recipients list
	var authority inventory.ACME
	o.StringVar(&authority.DirectoryURL, "acme", "", "reissue through the ACME authority with this directory `URL`")
	o.StringVar(&authority.Webroot, "acme-webroot", "", "`directory` the web server of the names serves")
	o.StringVar(&authority.Email, "acme-email", "", "contact `address` of the ACME account")
	o.BoolVar(&authority.AgreeToTerms, "agree-tos", false, "you have read and accept the authority's terms of service")
	from := o.String("from", "", "fix the findings of this scan `report`")
	o.BoolVar(&q.Apply, "apply", false, "write the new files")
	to := o.String("to", "", "move to this `target`")
	preset := o.String("policy", "standard", "`preset` for new keys and old data: standard, strict or cnsa2")
	at := o.String("at", "", "`time` of new signatures and certificates (default now)")
	o.StringVar(&q.Out, "out", "", "`directory` or name for the new files")
	o.StringVar(&q.CACertificate, "ca", "", "issue new certificates from this CA `certificate`")
	o.StringVar(&q.CAKey, "ca-key", "", "`key` of the CA")
	o.StringVar(&q.SignerCertificate, "signer-cert", "", "`certificate` to sign again with")
	o.StringVar(&q.SignerKey, "signer-key", "", "`key` to sign again with; for OpenPGP a secret key alone")
	o.StringVar(&q.Content, "content", "", "`file` a detached signature signs; refused for an input that carries its own content")
	o.Var(&verify, "verify-cert", "`certificate` of a signer or CA you vouch for (repeatable)")
	o.BoolVar(&q.Replace, "replace", false, "drop the old signatures")
	o.StringVar(&q.Force, "force", "", "go on although the original does not verify or is not vouched for, for this `reason`")
	o.StringVar(&q.Key, "key", "", "`key` that opens the old message")
	o.StringVar(&q.KeyCertificate, "key-cert", "", "`certificate` of -key, for CMS")
	o.Var(&recipients, "recipient", "`certificate` to encrypt to (repeatable)")
	passwordFile := o.String("password-file", "", "`file` with the password of the keys read")
	newFile := o.String("new-passphrase-file", "", "`file` with the passphrase for new keys")
	o.BoolVar(&q.AllowUnencryptedKey, "unencrypted-key", false, "write a new key unprotected although the old one was, or may have been, protected")
	tsa := o.String("tsa", "", "time-stamp a new CMS signature at this `URL`")
	tsaCA := o.String("tsa-ca", "", "accept a time-stamp only from an authority this `certificate` vouches for")
	operands, status, done := o.parse(args)
	if done {
		return status
	}

	switch {
	case *from != "" && len(operands) != 0:
		return o.badUsage("-from takes no verb or file")
	case *from != "" && (q.Out != "" || *to != ""):
		return o.badUsage("-from takes neither -out nor -to")
	case *from == "" && len(operands) != 2:
		return o.badUsage("want a verb and one file")
	case *from == "" && !slices.Contains([]string{"reissue", "re-sign", "re-encrypt", "rotate"}, operands[0]):
		return o.badUsage("the verb is reissue, re-sign, re-encrypt or rotate")
	}
	switch {
	case authority.DirectoryURL == "" && (authority.Webroot != "" || authority.Email != "" || authority.AgreeToTerms):
		return o.badUsage("-acme-webroot, -acme-email and -agree-tos go with -acme")
	case authority.DirectoryURL != "" && *from == "" && operands[0] != "reissue":
		return o.badUsage("-acme goes with reissue")
	case authority.DirectoryURL != "" && (q.CACertificate != "" || q.CAKey != ""):
		return o.badUsage("-acme takes the place of -ca")
	}
	if *tsaCA != "" && *tsa == "" {
		return o.badUsage("-tsa-ca goes with -tsa")
	}
	switch *preset {
	case "standard":
		q.Policy = policy.Standard()
	case "strict":
		q.Policy = policy.Strict()
	case "cnsa2":
		q.Policy = policy.CNSA2()
	default:
		return o.badUsage("-policy takes standard, strict or cnsa2")
	}
	var err error
	if q.Time, err = parseTime(*at); err != nil {
		return o.badUsage(err.Error())
	}
	if q.Password, err = env.password(*passwordFile); err != nil {
		return o.fail(exitUsage, err.Error())
	}
	defer clear(q.Password)
	if q.NewPassphrase, err = env.password(*newFile); err != nil {
		return o.fail(exitUsage, err.Error())
	}
	defer clear(q.NewPassphrase)
	q.Target = inventory.Target(*to)
	for _, p := range []*string{&q.Out, &q.CACertificate, &q.CAKey, &q.SignerCertificate, &q.SignerKey,
		&q.Content, &q.Key, &q.KeyCertificate} {
		*p = env.path(*p)
	}
	for _, p := range verify {
		q.VerifyCertificates = append(q.VerifyCertificates, env.path(p))
	}
	for _, p := range recipients {
		q.Recipients = append(q.Recipients, env.path(p))
	}
	if authority.DirectoryURL != "" {
		authority.Webroot = env.path(authority.Webroot)
		authority.Order = orderACME
		q.ACME = &authority
	}
	q.PDF = pdfHooks(string(q.Password))
	if *tsa != "" {
		client := &tsp.Client{Send: (&online.TSA{URL: *tsa}).Send}
		if *tsaCA != "" {
			anchors, err := env.certificates(*tsaCA)
			if err != nil {
				return o.fail(exitUsage, err.Error())
			}
			client.Verify = &tsp.VerifyOptions{Validate: validate.Options{Anchors: validate.Anchors(anchors...), Policy: q.Policy, AllowUnknownRevocation: true}}
		}
		q.Timestamp = client.Timestamp
	}

	status = exitOK
	show := func(verb inventory.Verb, file string, result *inventory.Result, err error) {
		if err != nil {
			var refused *inventory.FixError
			message := err.Error()
			if errors.As(err, &refused) {
				message = fmt.Sprintf("refused (%s): %s", refused.Failure, strings.TrimPrefix(refused.Err.Error(), "inventory: "))
			}
			status = o.fail(exitFound, fmt.Sprintf("%s %s: %s", verb, file, message))
			return
		}
		fmt.Fprintf(env.stdout, "%s %s:\n", verb, visible(file))
		for _, line := range result.Report {
			fmt.Fprintf(env.stdout, "  %s\n", visible(line))
		}
	}
	if *from == "" {
		q.Verb, q.Path = inventory.Verb(operands[0]), env.path(operands[1])
		result, err := inventory.Fix(ctx, q)
		show(q.Verb, operands[1], result, err)
	} else {
		f, err := os.Open(env.path(*from))
		if err != nil {
			return o.fail(exitUsage, err.Error())
		}
		findings, err := inventory.ReadFindings(f)
		f.Close()
		if err != nil {
			return o.fail(exitUsage, err.Error())
		}
		for i := range findings {
			if l := findings[i].Location; !strings.Contains(l, "!") && !strings.Contains(l, "://") {
				findings[i].Location = env.path(filepath.FromSlash(l))
			}
		}
		for _, outcome := range inventory.FixAll(ctx, findings, q) {
			show(outcome.Finding.Verb, outcome.Finding.Location, outcome.Result, outcome.Err)
		}
	}
	if !q.Apply && status == exitOK {
		fmt.Fprintln(env.stdout, "dry run: nothing was written; give -apply to write")
	}
	return status
}
