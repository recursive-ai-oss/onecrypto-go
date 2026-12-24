package inventory

import (
	"context"
	"crypto"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/internal/pemutil"
	"recursiveai.org/go/onecrypto/pkcs8"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/sshkey"
)

// Target names what to move to: "ml-dsa-44", "ml-dsa-65", "ml-dsa-87",
// "ml-dsa-65-ed25519", "ed25519", "ml-kem-512", "ml-kem-768", "ml-kem-1024",
// "x25519-ml-kem-768" or "x448-ml-kem-1024". The empty Target leaves the
// choice to the policy's NewSignature and NewKEM.
type Target string

var targets = map[Target]struct {
	alg      policy.Algorithm
	encrypts bool
}{
	"ml-dsa-44": {policy.MLDSA44, false}, "ml-dsa-65": {policy.MLDSA65, false}, "ml-dsa-87": {policy.MLDSA87, false},
	"ml-dsa-65-ed25519": {"MLDSA65-Ed25519-SHA512", false}, "ed25519": {policy.Ed25519, false},
	"ml-kem-512": {policy.MLKEM512, true}, "ml-kem-768": {policy.MLKEM768, true}, "ml-kem-1024": {policy.MLKEM1024, true},
	"x25519-ml-kem-768": {"MLKEM768-X25519-SHA3-256", true}, "x448-ml-kem-1024": {"MLKEM1024-X448-SHA3-256", true},
}

// Request says what to fix and with what. Every name is a file path.
type Request struct {
	Verb Verb
	// Path is the file to fix. It is never changed.
	Path   string
	Target Target
	// Policy judges the old data and the new keys. Nil means Standard.
	Policy *policy.Policy
	// Time is when new certificates start and signatures are made, and when
	// old ones are judged. Zero means the present.
	Time time.Time
	// Apply writes the files. Without it the fix checks what it can and says
	// what it would write.
	Apply bool
	// Out is a directory for the new files, or the name of the principal one.
	// Empty puts them beside Path, as name.pq.ext.
	Out string

	// CACertificate and CAKey issue new certificates.
	CACertificate, CAKey string
	// SignerCertificate and SignerKey make the new signature. For OpenPGP,
	// SignerKey alone, a secret key.
	SignerCertificate, SignerKey string
	// Content is the file a detached signature signs, for ReSign. It is never
	// set aside: a message or PDF file that carries what it signs is refused
	// with it, even when the file holds the same octets, as
	// cms.VerifyDetached refuses such a message, and so is any other verb.
	Content string
	// VerifyCertificates say whom the caller vouches for. A CMS message or PDF
	// file is signed again only when every signer of it is one of these
	// certificates, or was issued by a CA among them or by CACertificate. A
	// signer that only chains to a CA must have a certificate for signing: the
	// key usage, when present, has digitalSignature or nonRepudiation, and the
	// extended key usage, when present, emailProtection, anyExtendedKeyUsage or
	// document signing. Name the signer's own certificate to accept any other.
	// An expired certificate is reported, not refused. For OpenPGP, every
	// signature must be made by one of these keys. Where a CA issues a
	// certificate for the names of an old one, they also name the old
	// certificates, or the other CAs, whose names may be taken over.
	VerifyCertificates []string
	// Replace drops the old signatures instead of keeping them.
	Replace bool
	// Force, when not empty, is the reason to go on although the original
	// does not verify, although its signer is not one the caller vouches for,
	// or although a CA is to sign the names of a certificate of unknown
	// origin where that is otherwise refused: for a certificate with power
	// over others and everything FixAll reissues. It is recorded in the
	// result. It does not widen what is carried over, and a CA never certifies
	// a new identity for a signer that was accepted only because of it: name
	// the signer then.
	Force string
	// Key opens an encrypted message, with KeyCertificate for CMS.
	Key, KeyCertificate string
	// Recipients are the certificates to encrypt to.
	Recipients []string

	// Password opens the protected keys that are read.
	Password []byte `json:"-"`
	// NewPassphrase protects the private keys that are written. Without it, a
	// key that replaces a protected one is protected with Password.
	NewPassphrase []byte `json:"-"`
	// AllowUnencryptedKey writes a new private key in the clear although no
	// NewPassphrase is given and the one it replaces was protected, or is not
	// at hand: reissuing from a certificate or request, or making a new
	// signer. Without it, such a fix needs a NewPassphrase. A key that
	// replaces one read unprotected is written unprotected.
	AllowUnencryptedKey bool

	// Timestamp, when set, obtains an RFC 3161 token over the digest of a new
	// CMS signature, which is added to it; a tsp.Client's Timestamp method
	// fits. It is called only with Apply. A fix that cannot time-stamp what it
	// signs refuses.
	Timestamp func(ctx context.Context, h crypto.Hash, digest []byte) ([]byte, error)

	// PDF signs PDF files, which this package does not read or write itself.
	// Without it a PDF file is not signed again. The module
	// recursiveai.org/go/onecrypto/pdf has what it takes.
	PDF *PDF
	// ACME, when set, reissues a certificate by ordering one for the same DNS
	// names and addresses from an ACME authority, instead of CACertificate.
	ACME *ACME

	// Limits bounds the parsing of the files read.
	Limits policy.Limits

	// listed says that FixAll chose Path, not the caller.
	listed bool
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (Request) String() string { return "inventory.Request" }

// GoString does the same for %#v.
func (v Request) GoString() string { return v.String() }

// Failure says why a fix was refused.
type Failure string

// The failures. Where the library that opens a message keeps one error for a
// wrong key and altered data, the failure is WrongKey.
const (
	UnsupportedInput  Failure = "unsupported-input"
	UnsupportedTarget Failure = "unsupported-target"
	// InvalidOriginal means the signature to replace does not verify.
	InvalidOriginal  Failure = "invalid-original"
	WrongKey         Failure = "wrong-key"
	IntegrityFailure Failure = "integrity-failure"
	MissingInput     Failure = "missing-input"
)

// FixError is a refused fix. Nothing has been written when it is returned.
type FixError struct {
	Failure Failure
	Err     error
}

func (e *FixError) Error() string { return "inventory: " + string(e.Failure) + ": " + e.Err.Error() }

// Unwrap returns the cause.
func (e *FixError) Unwrap() error { return e.Err }

func refuse(f Failure, why string) error { return &FixError{f, errors.New(why)} }

// failed classifies an error of one of the libraries a fix uses.
func failed(f Failure, err error) error {
	var already *FixError
	switch {
	case errors.As(err, &already):
		return err
	// A decryption that must not say which of the two it was.
	case errors.Is(err, onecrypto.ErrWrongKey):
		f = WrongKey
	case errors.Is(err, onecrypto.ErrTampered) && f != InvalidOriginal:
		f = IntegrityFailure
	case errors.Is(err, onecrypto.ErrUnsupported) && f != InvalidOriginal:
		if f != UnsupportedTarget {
			f = UnsupportedInput
		}
	}
	return &FixError{f, err}
}

// Result is what a fix wrote, or would write.
type Result struct {
	Verb  Verb
	Input string
	// Files are the paths written; in a dry run, those that would be.
	Files []string
	// Report says in words what was done, kept and left out.
	Report []string
}

type output struct {
	// suffix follows the stem of the input: name.pq + suffix.
	suffix  string
	data    []byte
	private bool
}

type fixer struct {
	ctx    context.Context
	q      Request
	policy *policy.Policy
	// forcedSigner says that an old signature, or its signer, was accepted only
	// because of force.
	forcedSigner bool
	// locked says that the file being fixed holds a protected private key.
	locked bool
	// mode is the permissions of the file being fixed.
	mode    fs.FileMode
	outputs []output
	report  []string
}

func (f *fixer) say(line string) { f.report = append(f.report, line) }

func (f *fixer) add(suffix string, data []byte, private bool) {
	f.outputs = append(f.outputs, output{suffix, data, private})
}

// Fix runs one fix. It reads the files the request names, and, with Apply,
// writes new ones: never over an existing file, private keys readable by
// their owner only, the file that takes the place of the input no more widely
// readable than the input, and none at all when something fails.
//
// Rotate replaces an SSH key with an Ed25519 one. For an OpenPGP secret key,
// a key-encapsulation target (the default) adds a post-quantum encryption
// subkey; an ML-DSA target makes a new key with the same user IDs, certified by
// the old one, and writes the old key's revocation without applying it.
// A key file that holds more than the key, other text or a second block, is
// refused: the new key takes its place and the rest would be lost.
//
// Certificates and messages read are not trusted. A certificate that a CA of
// the caller issues takes over only the extensions that describe its subject
// (alternative names, key usages, basic and name constraints, policies and
// their constraints, TLS features, S/MIME capabilities); another critical
// extension refuses the fix, and another one is left out and reported.
//
// A CA reissues a certificate with power over others, or anything [FixAll]
// found, only when that CA or one of VerifyCertificates issued it, it is one of
// VerifyCertificates, or Force is given. Another certificate the caller names
// is reissued whoever issued it, and the report says so: check its names.
//
// A message or PDF file is signed again only for signers the caller vouches
// for, see [Request.VerifyCertificates], and the report names them. Without a
// named signer the new one takes the names of the first of them, and the report
// says whose. A CA certifies it only when no signer and no signature was taken
// on force. Each signature of a PDF file is judged as of [Request.Time]; one
// that fails and whose certificate has expired is judged as of its expiry, and
// the report gives that date. PEM and armor are read from text files only,
// never from inside binary ones. Revocation
// of an old signer's certificate is not checked: do not vouch for an issuer
// whose revoked certificates may still be in use.
//
// A PDF file keeps its old signatures, and the new one is appended. It is also
// refused, unless forced, when [PDF].Verify reports an error, or when forms
// were filled in or annotations added after the last signature: the new one
// would vouch for what no signer signed.
//
// With [Request.ACME], only a certificate is reissued, and it is the authority
// that decides whether the caller controls its names. One that [FixAll] found
// must still be vouched for, as for a CA.
func Fix(ctx context.Context, q Request) (*Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if q.Time.IsZero() {
		q.Time = time.Now()
	}
	q.Time = q.Time.UTC().Truncate(time.Second)
	f := &fixer{ctx: ctx, q: q, policy: q.Policy}
	if f.policy == nil {
		// A copy of its own: the caller's PDF functions are handed it.
		f.policy = policy.Standard()
	}
	if q.ACME != nil && (q.Verb != Reissue || q.CACertificate != "" || q.CAKey != "") {
		return nil, refuse(UnsupportedInput, "an ACME authority only reissues certificates, instead of a CA of yours")
	}
	if _, ok := targets[q.Target]; q.Target != "" && !ok {
		return nil, refuse(UnsupportedTarget, "there is no target "+string(q.Target))
	}
	data, err := f.read(q.Path)
	if err != nil {
		return nil, err
	}
	if q.Timestamp != nil && q.Verb != ReSign {
		return nil, refuse(UnsupportedInput, "only a new CMS signature is time-stamped")
	}
	if q.Content != "" && q.Verb != ReSign {
		return nil, refuse(UnsupportedInput, "only re-signing takes content")
	}
	info, err := os.Stat(q.Path)
	if err != nil {
		return nil, &FixError{MissingInput, err}
	}
	f.mode = info.Mode().Perm()
	switch q.Verb {
	case Reissue:
		err = f.reissue(data)
	case ReSign:
		err = f.resign(data)
	case ReEncrypt:
		err = f.reencrypt(data)
	case Rotate:
		err = f.rotate(data)
	default:
		err = refuse(UnsupportedInput, "nothing runs the verb "+string(q.Verb))
	}
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return f.write()
}

// maxInput bounds the files a fix holds in memory.
const maxInput = 64 << 20

func (f *fixer) read(name string) ([]byte, error) {
	if name == "" {
		return nil, refuse(MissingInput, "no file named")
	}
	// Looked at first, because opening a pipe can block.
	info, err := os.Stat(name)
	if err != nil {
		return nil, &FixError{MissingInput, err}
	}
	if !info.Mode().IsRegular() || info.Size() > maxInput {
		return nil, refuse(UnsupportedInput, name+" is not a regular file of a size that can be fixed")
	}
	file, err := os.Open(name)
	if err != nil {
		return nil, &FixError{MissingInput, err}
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxInput+1))
	if err != nil {
		return nil, &FixError{MissingInput, err}
	}
	if len(data) > maxInput {
		return nil, refuse(UnsupportedInput, name+" is too large")
	}
	return data, nil
}

// derOf returns the content of the first PEM block with one of the labels, or
// data itself.
func derOf(data []byte, labels ...string) []byte {
	for rest := pemutil.Text(data); ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			return data
		}
		for _, l := range labels {
			if b.Type == l {
				return b.Bytes
			}
		}
	}
}

// signer loads a private key file, and says whether it was protected.
func (f *fixer) signer(name string) (crypto.Signer, bool, error) {
	data, err := f.read(name)
	if err != nil {
		return nil, false, err
	}
	key, protected, err := f.privateKey(data)
	if err != nil {
		return nil, false, err
	}
	s, ok := key.(crypto.Signer)
	if !ok {
		return nil, false, refuse(WrongKey, name+" holds no signing key")
	}
	return s, protected, nil
}

// privateKey reads a private key in any of the forms of OpenSSL and OpenSSH.
func (f *fixer) privateKey(data []byte) (crypto.PrivateKey, bool, error) {
	missing := func(err error) error {
		switch {
		case !errors.Is(err, onecrypto.ErrPassphrase):
			return &FixError{UnsupportedInput, err}
		case len(f.q.Password) == 0:
			return refuse(MissingInput, "the key is protected and no password is given")
		}
		return refuse(WrongKey, "the password does not open the key")
	}
	b, _ := pemutil.Decode(data)
	if b != nil && b.Type == "OPENSSH PRIVATE KEY" {
		h, err := sshkey.Inspect(data)
		if err != nil {
			return nil, false, &FixError{UnsupportedInput, err}
		}
		k, err := sshkey.ParsePrivateKey(data, f.q.Password, policy.Limits{})
		if err != nil {
			return nil, false, missing(err)
		}
		if k.Key == nil {
			return nil, false, refuse(UnsupportedInput, "a key that is not in this file")
		}
		return k.Key, h.Cipher != "none", nil
	}
	o := f.q.Limits
	var info *pkcs8.PrivateKeyInfo
	var err error
	var protected bool
	switch {
	case b != nil:
		protected = hasProtectedKey(data)
		info, err = pkcs8.ParsePEM(data, f.q.Password, o)
	case pkcs8.IsEncrypted(data):
		protected = true
		info, err = pkcs8.Decrypt(data, f.q.Password, o)
	default:
		info, err = pkcs8.Parse(data, o)
	}
	if err != nil {
		return nil, false, missing(err)
	}
	if len(info.PrivateKey) > maxPrivateKey {
		return nil, false, refuse(UnsupportedInput, "the key is too large")
	}
	k, err := info.Key()
	if err != nil {
		return nil, false, &FixError{UnsupportedInput, err}
	}
	return k, protected, nil
}

// hasProtectedKey reports whether any private key in data is encrypted. A
// file may hold other blocks, or other keys, before the protected one.
func hasProtectedKey(data []byte) bool {
	if pkcs8.IsEncrypted(data) {
		return true
	}
	for rest := pemutil.Text(data); ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			return false
		}
		switch {
		case b.Type == "ENCRYPTED PRIVATE KEY", b.Headers["DEK-Info"] != "",
			strings.Contains(b.Headers["Proc-Type"], "ENCRYPTED"):
			return true
		case b.Type == "OPENSSH PRIVATE KEY":
			if h, err := sshkey.Inspect(pem.EncodeToMemory(b)); err == nil && h.Cipher != "none" {
				return true
			}
		}
	}
}

// passphrase is what protects a new key that replaces one which was, or was
// not, protected.
func (f *fixer) passphrase(wasProtected bool) ([]byte, error) {
	switch {
	case len(f.q.NewPassphrase) > 0:
		return f.q.NewPassphrase, nil
	case !wasProtected || f.q.AllowUnencryptedKey:
		f.say("the new private key is written unencrypted")
		return nil, nil
	case len(f.q.Password) == 0:
		return nil, refuse(MissingInput, "the old key is protected: give a new passphrase, or allow an unencrypted key")
	}
	f.say("the new private key is protected with the password of the old one")
	return f.q.Password, nil
}

// addReplacement writes the new private key that goes with a certificate or
// request. Unless the file read holds a protected key, nothing shows how the
// old one was kept, so writing this one in the clear takes the caller's word.
func (f *fixer) addReplacement(suffix string, key crypto.PrivateKey) error {
	if !f.locked && len(f.q.NewPassphrase) == 0 && !f.q.AllowUnencryptedKey {
		return refuse(MissingInput, "how the old private key is protected is not known: give a new passphrase, or allow an unencrypted key")
	}
	return f.addKey(suffix, key, f.locked)
}

// addKey writes a new private key as PKCS #8.
func (f *fixer) addKey(suffix string, key crypto.PrivateKey, wasProtected bool) error {
	encoded, err := pkcs8.Marshal(key)
	if err != nil {
		return failed(UnsupportedTarget, err)
	}
	label := "PRIVATE KEY"
	p, err := f.passphrase(wasProtected)
	if err != nil {
		return err
	}
	if len(p) > 0 {
		if encoded, err = pkcs8.Encrypt(encoded, p, nil); err != nil {
			return failed(UnsupportedTarget, err)
		}
		label = "ENCRYPTED PRIVATE KEY"
	}
	f.add(suffix, pem.EncodeToMemory(&pem.Block{Type: label, Bytes: encoded}), true)
	return nil
}

// names gives each output its path.
func (f *fixer) names() ([]string, error) {
	dir, base := filepath.Split(f.q.Path)
	ext := filepath.Ext(base)
	if ext == base {
		ext = ""
	}
	stem := strings.TrimSuffix(base, ext) + ".pq"
	principal := ""
	if f.q.Out != "" {
		if info, err := os.Stat(f.q.Out); err == nil && info.IsDir() {
			dir = f.q.Out
		} else {
			principal = f.q.Out
			var name string
			dir, name = filepath.Split(f.q.Out)
			stem = strings.TrimSuffix(name, filepath.Ext(name))
		}
	}
	seen := map[string]bool{}
	var out []string
	for i, o := range f.outputs {
		suffix := o.suffix
		// The suffix "*" stands for the input's own extension.
		suffix = strings.ReplaceAll(suffix, "*", ext)
		name := filepath.Join(dir, stem+suffix)
		if i == 0 && principal != "" {
			name = principal
		}
		if seen[name] {
			name = filepath.Join(dir, stem+".private"+suffix)
		}
		seen[name] = true
		if info, err := os.Stat(filepath.Dir(name)); err != nil || !info.IsDir() {
			return nil, refuse(MissingInput, "there is no directory to write "+name+" in")
		}
		if _, err := os.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
			return nil, refuse(UnsupportedInput, name+" exists, and nothing is overwritten")
		}
		out = append(out, name)
	}
	return out, nil
}

// write creates the files, all of them or none.
func (f *fixer) write() (result *Result, err error) {
	names, err := f.names()
	if err != nil {
		return nil, err
	}
	result = &Result{Verb: f.q.Verb, Input: f.q.Path, Files: names, Report: f.report}
	if !f.q.Apply {
		for _, n := range names {
			result.Report = append(result.Report, "would write "+n)
		}
		return result, nil
	}
	var created []string
	defer func() {
		if err != nil {
			for _, n := range created {
				if removeErr := os.Remove(n); removeErr != nil {
					err = errors.Join(err, removeErr)
				}
			}
			result = nil
		}
	}()
	for i, o := range f.outputs {
		mode := fs.FileMode(0o644)
		// It may hold what the input holds in the clear.
		if o.suffix == sameSuffix {
			mode = f.mode
		}
		if o.private {
			mode = 0o600
		}
		// O_EXCL also refuses a link planted under the name.
		file, err := os.OpenFile(names[i], os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			return result, &FixError{UnsupportedInput, err}
		}
		created = append(created, names[i])
		if o.private {
			// Whatever the umask took away, the owner keeps.
			err = file.Chmod(mode)
		}
		if err == nil {
			_, err = file.Write(o.data)
		}
		if err == nil {
			err = file.Sync()
		}
		if err = errors.Join(err, file.Close()); err != nil {
			return result, err
		}
		result.Report = append(result.Report, "wrote "+names[i])
	}
	return result, nil
}

// Outcome is the result of one finding of a list.
type Outcome struct {
	Finding Finding
	// Result is nil when the fix was refused, and Err says why.
	Result *Result
	Err    error
}

// FixAll runs a fix for each file and verb among the findings, with the keys
// and options of template; its Verb, Path, Target and Out are ignored. A
// finding it cannot serve is refused in its Outcome and the rest still run.
// The files of template's CA are not themselves fixed. Since nobody picked the
// files one by one, the CA reissues only certificates that it or one of
// VerifyCertificates issued.
func FixAll(ctx context.Context, findings []Finding, template Request) []Outcome {
	var out []Outcome
	done := map[string]bool{}
	isCA := func(location string) bool {
		for _, name := range []string{template.CACertificate, template.CAKey} {
			if name != "" && filepath.Clean(name) == filepath.Clean(filepath.FromSlash(location)) {
				return true
			}
		}
		return false
	}
	for _, finding := range findings {
		key := string(finding.Verb) + "\x00" + finding.Location
		if finding.Verb == Reconfigure || done[key] || isCA(finding.Location) {
			continue
		}
		done[key] = true
		o := Outcome{Finding: finding}
		if strings.Contains(finding.Location, "!") {
			o.Err = refuse(UnsupportedInput, "something inside a container is not fixed in place")
		} else {
			q := template
			q.Verb, q.Path, q.Target, q.Out = finding.Verb, filepath.FromSlash(finding.Location), "", ""
			q.listed = true
			// Only a new signature is time-stamped or takes content; the other
			// fixes of the list run without.
			if q.Verb != ReSign {
				q.Timestamp, q.Content = nil, ""
			}
			if q.Verb != Reissue {
				q.ACME = nil
			}
			o.Result, o.Err = Fix(ctx, q)
		}
		out = append(out, o)
	}
	return out
}
