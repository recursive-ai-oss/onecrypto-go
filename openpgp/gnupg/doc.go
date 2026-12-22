// Package gnupg reads the files GnuPG and other OpenPGP tools keep, and judges
// how far certificates can be trusted.
//
// It reads keybox files (pubring.kbx) and legacy keyrings, a GnuPG home
// directory with its private key files and trust database, and the shared
// certificate directory of draft-nwjw-openpgp-cert-d, which it also writes.
// [NewNetwork] gathers the certifications among a set of certificates, over
// which the flow model and GnuPG's classic model answer who a key belongs to.
//
// The package starts no program and opens no connection: it does not talk to
// gpg or gpg-agent. Everything read from a file is treated as hostile and
// bounded by [Limits].
package gnupg

import (
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/policy"
)

// Limits bounds the work done on GnuPG's files. A zero field means the default
// given beside it.
type Limits struct {
	// MaxBlobs is the most blobs of a keybox, the header included. Default
	// 1048576.
	MaxBlobs int
	// MaxBlobSize is the largest keybox blob in bytes. Default 16 MiB.
	MaxBlobSize int
	// MaxKeyFileSize is the largest private key file. Default 1 MiB.
	MaxKeyFileSize int
	// MaxKeyFiles is the most private key files of a home. Default 65536.
	MaxKeyFiles int
	// MaxDepth is the deepest nesting of a key's S-expression. Default 32.
	MaxDepth int
	// MaxS2KCount is the most octets hashed to unlock one private key.
	// Default 1<<30.
	MaxS2KCount int64
	// MaxTrustRecords is the most records of a trust database. Default
	// 4194304.
	MaxTrustRecords int
	// MaxLines is the most lines of an owner trust export. Default 4194304.
	MaxLines int
	// OpenPGP bounds the packets of the certificates inside.
	OpenPGP policy.Limits
}

func (l Limits) withDefaults() Limits {
	def := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&l.MaxBlobs, 1<<20)
	def(&l.MaxBlobSize, 16<<20)
	def(&l.MaxKeyFileSize, 1<<20)
	def(&l.MaxKeyFiles, 1<<16)
	def(&l.MaxDepth, 32)
	def(&l.MaxTrustRecords, 1<<22)
	def(&l.MaxLines, 1<<22)
	if l.MaxS2KCount <= 0 {
		l.MaxS2KCount = 1 << 30
	}
	l.OpenPGP = l.OpenPGP.WithDefaults()
	return l
}

func malformed(what string) error { return errs.New(errs.ErrFormat, "gnupg: malformed "+what) }

func unsupported(what string) error {
	return errs.New(errs.ErrUnsupported, "gnupg: "+what+" not supported")
}

func limited(what string) error { return errs.New(errs.ErrLimit, "gnupg: "+what+" limit exceeded") }
