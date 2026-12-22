// Package inventory finds the cryptography in files, directories and the
// archives and mail messages inside them: what algorithms are used where, how
// they stand against a large quantum computer, and what to do about it. [Scan]
// only reads. [Fix] writes new files beside old ones and changes nothing that
// is there.
//
// What is read: X.509 certificates, requests, revocation lists and OCSP
// responses; PKCS #1, #8, #12, SEC 1 and public keys, in DER or PEM; CMS
// (S/MIME and time-stamps); OpenSSH keys, certificates, key lists and
// signatures; OpenPGP keys, messages and signatures; the signatures of PDF
// files; zip, tar, gzip and bzip2 archives; and MIME messages and mbox files.
// A [Detector] adds other formats.
//
// Scanned data is untrusted: nothing found is verified, and every size, count
// and depth is bounded by [Options]. Reports name algorithms, sizes, names of
// certificate subjects and file paths, and never key material or passwords.
package inventory

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/policy"
)

// Kind says what an asset is.
type Kind string

// The kinds of asset.
const (
	Certificate        Kind = "certificate"
	CertificateRequest Kind = "certificate-request"
	RevocationList     Kind = "revocation-list"
	OCSPResponse       Kind = "ocsp-response"
	PublicKey          Kind = "public-key"
	PrivateKey         Kind = "private-key"
	KeyStore           Kind = "key-store"
	Signature          Kind = "signature"
	EncryptedData      Kind = "encrypted-data"
	Timestamp          Kind = "timestamp"
	Endpoint           Kind = "endpoint"
)

// Usage is what an asset serves, which decides the date by which it has to
// change.
type Usage string

// The usages.
const (
	General    Usage = "general"
	Signing    Usage = "code-signing"
	Web        Usage = "web"
	Network    Usage = "network"
	Encryption Usage = "encryption"
	SSH        Usage = "ssh"
	OpenPGP    Usage = "openpgp"
)

// AlgorithmUse is one algorithm of an asset.
type AlgorithmUse struct {
	policy.AlgorithmInfo
	// Class is filled in when the asset is added to a report, if left zero.
	Class policy.Class
}

// Asset is one piece of cryptography found somewhere.
type Asset struct {
	// ID is unique in a report; [Report.Add] assigns it.
	ID   string
	Kind Kind
	// Location is the path of the file, followed, for something inside an
	// archive, message or other container, by "!" and the member's name.
	Location string
	// Name is the subject of a certificate or request, or a key's comment or
	// user ID.
	Name string
	// NotAfter is when a certificate or key expires; zero if it does not say.
	NotAfter   time.Time
	Usage      Usage
	Algorithms []AlgorithmUse
	// DependsOn holds the IDs of assets this one relies on, such as the
	// certificate of a signer.
	DependsOn []string
}

// Severity orders findings.
type Severity uint8

// The severities.
const (
	Info Severity = iota
	Low
	Medium
	High
)

// String returns "info", "low", "medium" or "high".
func (s Severity) String() string {
	switch s {
	case Info:
		return "info"
	case Low:
		return "low"
	case Medium:
		return "medium"
	}
	return "high"
}

// Reason is why an asset needs action.
type Reason string

// The reasons.
const (
	ReasonQuantumVulnerable Reason = "quantum-vulnerable"
	// ReasonHarvest marks encryption that a large quantum computer will open
	// later for anyone who records it now.
	ReasonHarvest Reason = "harvest-now-decrypt-later"
	ReasonWeak    Reason = "weak"
	ReasonExpiry  Reason = "expiry"
)

// Verb is what to do about a finding.
type Verb string

// The verbs. Reconfigure has nothing for [Fix] to run.
const (
	Reissue     Verb = "reissue"
	ReSign      Verb = "re-sign"
	ReEncrypt   Verb = "re-encrypt"
	Rotate      Verb = "rotate"
	Reconfigure Verb = "reconfigure"
)

// Finding is an asset that needs action. An asset has at most one, for the
// gravest reason.
type Finding struct {
	Asset    string
	Location string
	Severity Severity
	Reason   Reason
	Verb     Verb
	// Deadline says by when, with the source of the date.
	Deadline string
	// Command is the command line of the onecrypto tool that does it. It is
	// empty when there is none, as for something inside an archive.
	Command string
}

// IssueKind says why something could not be read.
type IssueKind string

// The kinds of issue.
const (
	Unrecognised  IssueKind = "unrecognised"
	Malformed     IssueKind = "malformed"
	LimitExceeded IssueKind = "limit-exceeded"
	Unreadable    IssueKind = "unreadable"
	Encrypted     IssueKind = "encrypted"
)

// Issue is something a scan could not look into.
type Issue struct {
	Location string
	Kind     IssueKind
	Detail   string
}

// Report is the result of a scan. Its zero value, with Time set, can also be
// filled with [Report.Add].
type Report struct {
	// Time is the reference time: expiry is judged at it.
	Time     time.Time
	Assets   []Asset
	Findings []Finding
	Issues   []Issue

	expiryWarning time.Duration
	classify      func(policy.AlgorithmInfo) policy.Class
}

const defaultExpiryWarning = 30 * 24 * time.Hour

// Add classifies an asset, puts it in the report with any finding it calls
// for, and returns the ID it was given. Use it for assets a scan cannot find
// by reading files, such as TLS endpoints.
func (r *Report) Add(a Asset) string {
	a.ID = "asset-" + strconv.Itoa(len(r.Assets)+1)
	classify := r.classify
	if classify == nil {
		classify = policy.Classify
	}
	a.Algorithms = slices.Clone(a.Algorithms)
	for i := range a.Algorithms {
		if u := &a.Algorithms[i]; u.Class == policy.ClassUnknown {
			u.Class = classify(u.AlgorithmInfo)
		}
	}
	if a.Usage == "" {
		a.Usage = General
	}
	r.Assets = append(r.Assets, a)
	if f, ok := r.judge(a); ok {
		r.Findings = append(r.Findings, f)
	}
	return a.ID
}

func (r *Report) judge(a Asset) (Finding, bool) {
	var f Finding
	found := false
	note := func(s Severity, why Reason) {
		if !found || s > f.Severity {
			f.Severity, f.Reason, found = s, why, true
		}
	}
	var weak, vulnerable, establishes, safeEstablishment bool
	for _, u := range a.Algorithms {
		key := u.Role == policy.RoleKeyEstablishment || u.Role == policy.RolePublicKeyEncryption
		establishes = establishes || key
		safeEstablishment = safeEstablishment || key && (u.Class == policy.Hybrid || u.Class == policy.PostQuantum)
		switch u.Class {
		case policy.Weak:
			weak = true
		case policy.QuantumVulnerable:
			vulnerable = true
		}
	}
	// An endpoint that can agree on a key in a way that lasts needs nothing
	// for the recorded traffic.
	if a.Kind == Endpoint && safeEstablishment {
		vulnerable = false
	}
	if weak {
		note(High, ReasonWeak)
	}
	at := r.Time
	warning := r.expiryWarning
	if warning == 0 {
		warning = defaultExpiryWarning
	}
	if !a.NotAfter.IsZero() && (a.Kind == Certificate || a.Kind == PublicKey || a.Kind == PrivateKey) {
		switch {
		case at.After(a.NotAfter):
			note(High, ReasonExpiry)
		case at.Add(warning).After(a.NotAfter):
			note(Medium, ReasonExpiry)
		}
	}
	// Revocation data is replaced by whoever signs it, not by its holder.
	if vulnerable && a.Kind != RevocationList && a.Kind != OCSPResponse {
		switch {
		// OpenSSH has no post-quantum key type to move to.
		case a.Usage == SSH:
			note(Info, ReasonQuantumVulnerable)
		case a.Kind == EncryptedData || a.Usage == Encryption || a.Kind == Endpoint && establishes:
			note(Medium, ReasonHarvest)
		default:
			note(Low, ReasonQuantumVulnerable)
		}
	}
	if !found {
		return f, false
	}
	f.Asset, f.Location = a.ID, a.Location
	switch {
	case a.Kind == Endpoint:
		f.Verb = Reconfigure
	case a.Kind == EncryptedData:
		f.Verb = ReEncrypt
	case a.Kind == Signature || a.Kind == Timestamp:
		f.Verb = ReSign
	case a.Kind == RevocationList || a.Kind == OCSPResponse:
		f.Verb = ReSign
	case a.Usage == SSH && a.Kind != Certificate, a.Usage == OpenPGP:
		f.Verb = Rotate
	default:
		f.Verb = Reissue
	}
	f.Deadline = deadline(a, f.Reason)
	f.Command = command(f.Verb, a)
	return f, true
}

// deadline gives the date by use: NSA CNSA 2.0 where it names the use, and
// otherwise NIST IR 8547.
func deadline(a Asset, why Reason) string {
	switch why {
	case ReasonWeak:
		return "now"
	case ReasonExpiry:
		return a.NotAfter.UTC().Format("2006-01-02")
	}
	switch a.Usage {
	case Signing:
		return "2030 (CNSA 2.0: software and firmware signing)"
	case Network:
		return "2030 (CNSA 2.0: networking equipment)"
	case Web:
		return "2033 (CNSA 2.0: web browsers, servers and cloud services)"
	}
	return "2035 (NIST IR 8547 initial public draft: disallowed after 2035)"
}

func command(v Verb, a Asset) string {
	// Only a plain file can be fixed in place. The name comes from the file
	// system, so it is quoted for the shell, and one that a terminal would
	// not show as it is gets no command at all.
	if v == Reconfigure || a.Location == "" || strings.Contains(a.Location, "!") ||
		strings.ContainsFunc(a.Location, func(r rune) bool { return !strconv.IsPrint(r) }) {
		return ""
	}
	if a.Kind == RevocationList || a.Kind == OCSPResponse || a.Kind == KeyStore || a.Kind == Timestamp ||
		a.Kind == Certificate && a.Usage == SSH {
		return ""
	}
	path := a.Location
	if strings.HasPrefix(path, "-") {
		path = "./" + path
	}
	target := "ml-dsa-65"
	switch {
	case a.Usage == SSH:
		target = "ed25519"
	case v == ReEncrypt || a.Usage == Encryption:
		target = "x25519-ml-kem-768"
	}
	return "onecrypto fix " + string(v) + " '" + strings.ReplaceAll(path, "'", `'\''`) + "' --to " + target
}
