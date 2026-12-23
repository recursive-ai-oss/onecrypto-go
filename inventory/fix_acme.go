package inventory

// Reissuing through an ACME authority (RFC 8555). This package makes the key
// and the request and writes the challenge files; the exchange with the
// authority is the caller's function, so that nothing here opens a connection.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

// ACME says from which authority to order a certificate, and how.
type ACME struct {
	// DirectoryURL is the authority's directory.
	DirectoryURL string
	// Webroot is the directory that the web server of the names serves. The
	// answers to http-01 challenges are written below it. Needed with Apply.
	Webroot string
	// Email, if not empty, is the contact of the account.
	Email string
	// AgreeToTerms says that a person has read and accepts the authority's
	// terms of service. Without it nothing is ordered.
	AgreeToTerms bool
	// Order obtains the certificate: it makes an account, having agreed to the
	// terms, orders the names, publishes the challenges with
	// [ACMEOrder.Publish], sends the request and returns the chain, the new
	// certificate first. It is called only with Apply. When the authority will
	// not certify the kind of key in the request, it returns an error matching
	// [ErrKeyRefused]. Package online/acme has what it takes.
	Order func(ctx context.Context, o *ACMEOrder) ([]*x509.Certificate, error)
}

// ACMEOrder is what one order asks for.
type ACMEOrder struct {
	DirectoryURL string
	Email        string
	// Names are the DNS names and IP addresses to order.
	Names []string
	// Request is the DER certificate request, signed by the new key.
	Request []byte

	webroot string
}

// ErrKeyRefused is returned by an [ACME.Order] whose authority will not
// certify the key of the request.
var ErrKeyRefused = errors.New("inventory: the authority does not certify this kind of key")

const challengeDir = ".well-known/acme-challenge"

// base64url reports whether s is 1 to 256 characters of that alphabet, which is
// all a token or a key thumbprint holds (RFC 8555 8.1, 8.3).
func base64url(s string) bool {
	return len(s) > 0 && len(s) <= 256 && strings.Trim(s,
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") == ""
}

// Publish writes the answer to an http-01 challenge below the web root, and
// returns the function that removes it. The token comes from the authority, so
// both arguments are checked: nothing is written outside the challenge
// directory, through a link that leaves the web root, or over a file.
func (o *ACMEOrder) Publish(token, keyAuthorization string) (remove func() error, err error) {
	thumbprint, ok := strings.CutPrefix(keyAuthorization, token+".")
	if !base64url(token) || !ok || !base64url(thumbprint) {
		return nil, errors.New("inventory: the challenge is not an http-01 token and its key authorization")
	}
	root, err := os.OpenRoot(o.webroot)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			root.Close()
		}
	}()
	for _, dir := range []string{".well-known", challengeDir} {
		if err := root.Mkdir(dir, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
	}
	name := challengeDir + "/" + token
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return nil, err
	}
	_, err = file.WriteString(keyAuthorization)
	if err = errors.Join(err, file.Close()); err != nil {
		return nil, errors.Join(err, root.Remove(name))
	}
	return func() error { return errors.Join(root.Remove(name), root.Close()) }, nil
}

// maxACMENames bounds the names of one order.
const maxACMENames = 100

// orderedNames returns the names of old that an authority can validate.
func (f *fixer) orderedNames(old *pkix.Certificate) ([]pkix.GeneralName, []string, error) {
	all, err := old.Extensions.SubjectAltNames()
	if err != nil {
		return nil, nil, &FixError{UnsupportedInput, err}
	}
	var kept []pkix.GeneralName
	var names []string
	for _, n := range all {
		var name string
		switch a, ok := netip.AddrFromSlice(n.IP); {
		case n.Kind == pkix.IPAddress && ok:
			name = a.String()
		case n.Kind == pkix.DNSName:
			// A wildcard takes dns-01, which needs the zone.
			if strings.Contains(n.Text, "*") {
				return nil, nil, refuse(UnsupportedInput, "a wildcard name cannot be validated over HTTP")
			}
			if name = n.Text; name == "" || len(name) > 253 || strings.Trim(name,
				"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.") != "" {
				return nil, nil, refuse(UnsupportedInput, strconv.Quote(name)+" is not a DNS name")
			}
		default:
			f.say("left out a subject alternative name that is neither a DNS name nor an address")
			continue
		}
		if !slices.Contains(names, name) {
			if len(names) == maxACMENames {
				return nil, nil, refuse(UnsupportedInput, "the certificate has too many names")
			}
			kept, names = append(kept, n), append(names, name)
		}
	}
	if len(names) == 0 {
		return nil, nil, refuse(UnsupportedInput, "the certificate names no DNS name or address")
	}
	return kept, names, nil
}

func (f *fixer) reissueACME(data []byte) error {
	a := f.q.ACME
	old, err := pkix.ParseCertificate(derOf(data, "CERTIFICATE"), nil)
	if err != nil {
		return refuse(UnsupportedInput, "an ACME authority reissues certificates, and this is none")
	}
	bc, err := old.Extensions.BasicConstraints()
	if err != nil {
		return &FixError{UnsupportedInput, err}
	}
	if bc != nil && bc.CA || usageOfCertificate(old) == Encryption {
		return refuse(UnsupportedInput, "an ACME authority issues no CA and no encryption certificate")
	}
	// Nobody picked the files of a list one by one, a planted one included.
	if f.q.listed {
		if err := f.vouched(nil, old, true); err != nil {
			return err
		}
	}
	kept, names, err := f.orderedNames(old)
	if err != nil {
		return err
	}
	// What the order needs from the caller. A dry run says what is missing, so
	// that it promises no more than the real run can do.
	var missing string
	switch info, err := os.Stat(a.Webroot); {
	case a.Order == nil:
		missing = "nothing is given to order with"
	case !a.AgreeToTerms:
		missing = "the authority's terms of service are not agreed to"
	case a.Webroot == "":
		missing = "no web root to answer the challenges in"
	case err != nil || !info.IsDir():
		missing = "the web root is not a directory"
	}
	if missing != "" && f.q.Apply {
		return refuse(MissingInput, missing)
	}
	san, err := pkix.SubjectAltNameExtension(kept)
	if err != nil {
		return &FixError{UnsupportedInput, err}
	}
	reported := len(f.report)
	key, _, err := f.newKey(false)
	if err != nil {
		return err
	}
	// What can be refused without asking the authority is refused first.
	prepare := func(key crypto.PrivateKey) (*pkix.CertificateRequest, error) {
		signer, ok := key.(crypto.Signer)
		if !ok {
			return nil, refuse(UnsupportedTarget, "the new key cannot sign a request")
		}
		r, err := pkix.CreateRequest(&pkix.RequestTemplate{Extensions: pkix.Extensions{san}}, signer, f.signatureOptions())
		if err != nil {
			return nil, failed(UnsupportedTarget, err)
		}
		f.outputs = nil
		f.add(sameSuffix, nil, false)
		if err := f.addReplacement(keySuffix, key); err != nil {
			return nil, err
		}
		paths, err := f.names()
		if err == nil && f.q.Apply {
			err = creatable(paths)
		}
		return r, err
	}
	request, err := prepare(key)
	if err != nil {
		return err
	}
	what := strings.Join(names, ", ") + " from " + strconv.Quote(a.DirectoryURL)
	if !f.q.Apply {
		f.say("would order a certificate for " + what)
		if missing != "" {
			f.say("applying would be refused: " + missing)
		}
		return nil
	}
	order := func(r *pkix.CertificateRequest) ([]*x509.Certificate, error) {
		chain, err := a.Order(f.ctx, &ACMEOrder{DirectoryURL: a.DirectoryURL, Email: a.Email,
			Names: slices.Clone(names), Request: bytes.Clone(r.Raw), webroot: a.Webroot})
		if err == nil && (len(chain) == 0 || !bytes.Equal(chain[0].RawSubjectPublicKeyInfo, r.PublicKey.Raw)) {
			err = errors.New("inventory: the certificate returned does not hold the new key")
		}
		return chain, err
	}
	chain, err := order(request)
	// The policy's own choice gives way to a key that authorities do certify.
	// A target the caller asked for does not.
	if errors.Is(err, ErrKeyRefused) && f.q.Target == "" {
		fallback, generateErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if generateErr != nil {
			return generateErr
		}
		if f.policy.CheckKey(&fallback.PublicKey, policy.UseSign, f.q.Time).Err() == nil {
			f.report = f.report[:reported]
			f.say("the authority does not certify the post-quantum key: the new key is ECDSA P-256, which is not post-quantum")
			// It may have refused the request for another reason: show which.
			answer := err.Error()
			f.say("the authority's answer: " + strconv.Quote(answer[:min(len(answer), 500)]))
			if request, err = prepare(fallback); err != nil {
				return err
			}
			chain, err = order(request)
		}
	}
	if err != nil {
		if errors.Is(err, ErrKeyRefused) {
			return &FixError{UnsupportedTarget, err}
		}
		return failed(MissingInput, err)
	}
	var out []byte
	for _, c := range chain {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	f.outputs[0].data = out
	f.say("ordered a certificate for " + what)
	f.say("the chain is not validated against a trust anchor")
	f.say("the account key is not kept: revoke the certificate with its own key")
	f.say("the old certificate stays valid until it expires or is revoked")
	return nil
}

// creatable reports whether the files can be made, by making and removing
// them. A certificate is not ordered for a key that could then not be kept: the
// order spends the authority's rate limit.
func creatable(names []string) error {
	for _, name := range names {
		file, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return &FixError{MissingInput, err}
		}
		if err := errors.Join(file.Close(), os.Remove(name)); err != nil {
			return &FixError{MissingInput, err}
		}
	}
	return nil
}
