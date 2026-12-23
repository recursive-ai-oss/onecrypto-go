package validate

import (
	"bytes"
	"crypto/x509"
	"errors"
	"slices"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/pkix"
)

// maxSystemAnchors bounds the roots taken from the system for one target.
const maxSystemAnchors = 32

// SystemAnchors returns the operating system's roots that could anchor a path
// for target, so that they can be added to Options.Anchors. It asks
// crypto/x509 to verify target, with o.Intermediates, at o.Time, against the
// system roots, and returns the root of each chain found. Accepting a chain
// here says nothing: only [Validate] with the returned anchors gives a
// verdict. No root and a nil error means that no system root was found to fit.
//
// This reads the trust store of the machine, which nothing else in this
// package does. The purpose asked of the system is taken from o.ExtKeyUsage,
// o.ServerName and o.WebPKI; without one any purpose is allowed. A nil o is
// the zero value.
//
// It cannot see everything the system knows:
//
//   - a path that crypto/x509 cannot build is not found, for example one with
//     a certificate it cannot parse (Ed448, Brainpool and post-quantum keys,
//     negative serial numbers) or a SHA-1 signature;
//   - restrictions that a system attaches to a root and that crypto/x509 does
//     not apply to the chain at hand, such as a distrust date or a limit to
//     certain purposes, do not carry over to the anchor returned.
//
// On Windows and macOS the platform verifier builds the chains, and may fetch
// missing certificates while it does. The SSL_CERT_FILE and SSL_CERT_DIR
// variables replace the roots on other systems, as they do for crypto/x509.
//
// The error matches onecrypto.ErrUnsupported when crypto/x509 cannot read
// target or the system roots cannot be loaded.
func SystemAnchors(target *pkix.Certificate, o *Options) ([]Anchor, error) {
	if target == nil {
		return nil, errMissing
	}
	var opts Options
	if o != nil {
		opts = *o
	}
	leaf, err := target.X509()
	if err != nil {
		return nil, err
	}
	at := opts.Time
	if at.IsZero() {
		at = time.Now()
	}
	intermediates := x509.NewCertPool()
	for i, c := range opts.Intermediates {
		if i == 1024 {
			break
		}
		if c == nil {
			continue
		}
		if x, err := c.X509(); err == nil {
			intermediates.AddCert(x)
		}
	}
	chains, err := leaf.Verify(x509.VerifyOptions{
		Intermediates: intermediates, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{systemPurpose(&opts)},
	})
	if err != nil {
		var roots x509.SystemRootsError
		if errors.As(err, &roots) {
			return nil, errs.Wrap(errs.ErrUnsupported, "validate: the system roots cannot be loaded", err)
		}
		// Nothing was found. The validation says why the path fails.
		return nil, nil
	}
	var out []Anchor
	for _, chain := range chains {
		if len(chain) == 0 || len(out) == maxSystemAnchors {
			continue
		}
		raw := chain[len(chain)-1].Raw
		if slices.ContainsFunc(out, func(a Anchor) bool { return bytes.Equal(a.Certificate.Raw, raw) }) {
			continue
		}
		if root, err := pkix.ParseCertificate(raw, nil); err == nil {
			out = append(out, Anchor{Certificate: root})
		}
	}
	return out, nil
}

// systemPurpose is the extended key usage the options ask for, as far as
// crypto/x509 can name it.
func systemPurpose(o *Options) x509.ExtKeyUsage {
	if o.ServerName != "" || o.WebPKI != nil && o.WebPKI.ServerAuth {
		return x509.ExtKeyUsageServerAuth
	}
	// The purposes of RFC 5280 4.2.1.12, under id-kp.
	if id := o.ExtKeyUsage; len(id) == 9 && id[:8].String() == "1.3.6.1.5.5.7.3" {
		switch id[8] {
		case 1:
			return x509.ExtKeyUsageServerAuth
		case 2:
			return x509.ExtKeyUsageClientAuth
		case 3:
			return x509.ExtKeyUsageCodeSigning
		case 4:
			return x509.ExtKeyUsageEmailProtection
		case 8:
			return x509.ExtKeyUsageTimeStamping
		case 9:
			return x509.ExtKeyUsageOCSPSigning
		}
	}
	return x509.ExtKeyUsageAny
}
