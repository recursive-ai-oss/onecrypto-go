// Assets a scan cannot find in the files it is given, and reading a report back.

package inventory

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/pemutil"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

// TLSEndpoint is what is known of a TLS server, for [Report.AddTLSEndpoint].
// This package opens no connection: online.TLSProbe finds these out.
type TLSEndpoint struct {
	// Address is the host and port.
	Address string
	// Protocol and CipherSuite name those of a completed handshake; both are
	// empty when there was none.
	Protocol, CipherSuite string
	// Groups are the post-quantum and hybrid key-exchange groups the server
	// accepts, by their names in the TLS Supported Groups registry.
	Groups []string
	// Preferred is the group the server chooses, if that is known.
	Preferred string
	// Certificates are those presented, the server's own first.
	Certificates []*x509.Certificate
}

// AddTLSEndpoint puts a server in the report: the endpoint, at the location
// "tls://" and its address, and each certificate it presented.
func (r *Report) AddTLSEndpoint(e TLSEndpoint) {
	location := "tls://" + e.Address
	a := Asset{Kind: Endpoint, Location: location, Usage: Web,
		Name: strings.TrimSpace(e.Protocol + " " + e.CipherSuite)}
	group := func(name string) {
		if slices.ContainsFunc(a.Algorithms, func(u AlgorithmUse) bool { return u.Name == name }) {
			return
		}
		u := use(name, policy.RoleKeyEstablishment, "", 0, "")
		switch {
		case !strings.Contains(name, "MLKEM"):
			u.Class = policy.QuantumVulnerable
		case strings.HasPrefix(name, "MLKEM"):
			u.Class = policy.PostQuantum
		default:
			u.Class = policy.Hybrid
		}
		a.Algorithms = append(a.Algorithms, u)
	}
	for _, g := range e.Groups {
		group(g)
	}
	switch {
	case e.Preferred != "":
		group(e.Preferred)
	case len(e.Groups) == 0 && e.Protocol != "":
		group("classical key exchange")
	}
	for i, c := range e.Certificates {
		if i >= maxPresented {
			r.Issues = append(r.Issues, Issue{location, LimitExceeded, "too many certificates presented"})
			break
		}
		if c == nil {
			continue
		}
		at := location + "!certificate-" + strconv.Itoa(i+1)
		parsed, err := pkix.ParseCertificate(c.Raw, nil)
		if err != nil {
			r.Issues = append(r.Issues, Issue{at, Malformed, err.Error()})
			continue
		}
		a.DependsOn = append(a.DependsOn, r.Add(certificateAsset(at, parsed)))
	}
	r.Add(a)
}

const (
	maxPresented   = 32
	maxRootFile    = 32 << 20
	maxSystemRoots = 10_000
)

// The places Unix systems keep their trusted roots, the ones crypto/x509 reads.
var (
	rootFiles = []string{
		"/etc/ssl/certs/ca-certificates.crt",
		"/etc/pki/tls/certs/ca-bundle.crt",
		"/etc/ssl/ca-bundle.pem",
		"/etc/pki/tls/cacert.pem",
		"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
		"/etc/ssl/cert.pem",
	}
	rootDirs = []string{"/etc/ssl/certs", "/etc/pki/tls/certs"}
)

// AddSystemRoots puts the operating system's trusted root certificates in the
// report, at locations beginning "os-store!". It reads the PEM files that Unix
// systems keep: the file SSL_CERT_FILE names, or the first of the usual
// bundles, and the directories SSL_CERT_DIR lists. The usual directories are
// read only when there is no bundle. On Windows, and where nothing is found,
// the error matches onecrypto.ErrUnsupported. On macOS this is the file
// /etc/ssl/cert.pem, not the keychains.
func (r *Report) AddSystemRoots(ctx context.Context) error {
	none := errs.New(errs.ErrUnsupported, "inventory: no file of system roots on this system")
	if runtime.GOOS == "windows" {
		return none
	}
	files := rootFiles
	if f := os.Getenv("SSL_CERT_FILE"); f != "" {
		files = []string{f}
	}
	var found []string
	for _, f := range files {
		if info, err := os.Stat(f); err == nil && info.Mode().IsRegular() {
			found = []string{f}
			break
		}
	}
	var dirs []string
	if d := os.Getenv("SSL_CERT_DIR"); d != "" {
		dirs = filepath.SplitList(d)
	} else if len(found) == 0 {
		dirs = rootDirs
	}
	for _, d := range dirs {
		entries, _ := os.ReadDir(d)
		for _, entry := range entries {
			name := filepath.Join(d, entry.Name())
			if info, err := os.Stat(name); err == nil && info.Mode().IsRegular() && len(found) < maxSystemRoots {
				found = append(found, name)
			}
		}
	}
	seen := map[string]bool{}
	for _, name := range found {
		if err := ctx.Err(); err != nil {
			return err
		}
		location := "os-store!" + filepath.ToSlash(name)
		data, err := readBounded(name, maxRootFile)
		if err != nil {
			r.Issues = append(r.Issues, Issue{location, Unreadable, reason(err)})
			continue
		}
		data = pemutil.Text(data)
		for n := 1; len(seen) < maxSystemRoots; n++ {
			var b *pem.Block
			if b, data = pem.Decode(data); b == nil {
				break
			}
			if b.Type != "CERTIFICATE" || seen[string(b.Bytes)] {
				continue
			}
			seen[string(b.Bytes)] = true
			at := location + "!" + strconv.Itoa(n)
			c, err := pkix.ParseCertificate(b.Bytes, nil)
			if err != nil {
				r.Issues = append(r.Issues, Issue{at, Malformed, err.Error()})
				continue
			}
			r.Add(certificateAsset(at, c))
		}
	}
	if len(seen) == 0 {
		return none
	}
	return nil
}

func readBounded(name string, limit int64) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var b bytes.Buffer
	if _, err := b.ReadFrom(io.LimitReader(f, limit+1)); err != nil {
		return nil, err
	}
	if int64(b.Len()) > limit {
		return nil, errs.New(errs.ErrLimit, "inventory: file too large")
	}
	return b.Bytes(), nil
}

// maxReportJSON bounds a report read back.
const maxReportJSON = 64 << 20

// ReadFindings reads the findings of a report that [Report.WriteJSON] wrote,
// for [FixAll]. Input over 64 MiB gives an error matching
// onecrypto.ErrLimit, and anything that is not such a report one matching
// onecrypto.ErrFormat. The findings name the files a fix will work on: take
// them only from a report you trust.
func ReadFindings(r io.Reader) ([]Finding, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxReportJSON+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxReportJSON {
		return nil, errs.New(errs.ErrLimit, "inventory: the report is too large")
	}
	bad := errs.New(errs.ErrFormat, "inventory: not a JSON report of a scan")
	var report struct {
		Findings []struct {
			Asset, Location, Severity, Deadline, Command string
			Reason                                       Reason
			Verb                                         Verb
		} `json:"findings"`
	}
	if json.Unmarshal(data, &report) != nil || report.Findings == nil {
		return nil, bad
	}
	var out []Finding
	for _, f := range report.Findings {
		severity := slices.IndexFunc([]Severity{Info, Low, Medium, High}, func(s Severity) bool { return s.String() == f.Severity })
		known := slices.Contains([]Verb{Reissue, ReSign, ReEncrypt, Rotate, Reconfigure}, f.Verb)
		if severity < 0 || !known || f.Location == "" {
			return nil, bad
		}
		out = append(out, Finding{Asset: f.Asset, Location: f.Location, Severity: Severity(severity), Reason: f.Reason,
			Verb: f.Verb, Deadline: f.Deadline, Command: f.Command})
	}
	return out, nil
}
