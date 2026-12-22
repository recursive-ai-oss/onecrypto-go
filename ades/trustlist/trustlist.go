// Package trustlist reads the EU Trusted Lists (ETSI TS 119 612), loads them
// from the European list of lists, and says whether a certificate is qualified
// (ETSI TS 119 615) under Regulation (EU) 910/2014.
//
// [Load] is where trust starts: the list of lists is checked against the
// certificates the caller gives, which the European Commission publishes in
// its Official Journal, and each national list against the certificates the
// list of lists names for it. A list whose signature does not verify is not
// used, a list of lists past its next update stops everything, and a national
// list past its next update is used with a warning.
//
// Nothing is fetched: [Load] asks a function of the caller's for each list.
//
// # What is not covered
//
// Pivot lists of lists, the machine-readable form of the rules of older
// national practice (qualification of certificates issued before July 2016 by
// policy identifier alone), and service extensions other than qualifications,
// additional service information and take-over notices. A service with another
// extension marked critical is not used.
package trustlist

import (
	"slices"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/pkix"
)

const (
	listBase     = "http://uri.etsi.org/TrstSvc/TrustedList/"
	serviceTypes = "http://uri.etsi.org/TrstSvc/Svctype/"

	// TypeListOfLists and TypeNationalList are the TSLType of the European
	// list of lists and of a national list.
	TypeListOfLists  = listBase + "TSLType/EUlistofthelists"
	TypeNationalList = listBase + "TSLType/EUgeneric"

	// ServiceCAQC is the type of a service that issues qualified certificates.
	ServiceCAQC = serviceTypes + "CA/QC"
	// StatusGranted is the status of a qualified service that may be relied
	// on.
	StatusGranted = listBase + "Svcstatus/granted"

	// The additional service information that says what a service's
	// certificates are for.
	ForSignatures        = listBase + "SvcInfoExt/ForeSignatures"
	ForSeals             = listBase + "SvcInfoExt/ForeSeals"
	ForWebAuthentication = listBase + "SvcInfoExt/ForWebSiteAuthentication"
)

// activeStatuses are those under which a service is trusted: granted, and the
// statuses before July 2016 and for services that are not qualified that say
// the same.
var activeStatuses = []string{
	StatusGranted,
	listBase + "Svcstatus/accredited",
	listBase + "Svcstatus/undersupervision",
	listBase + "Svcstatus/supervisionincessation",
	listBase + "Svcstatus/recognisedatnationallevel",
	listBase + "Svcstatus/setbynationallaw",
}

func active(status string) bool { return slices.Contains(activeStatuses, status) }

// List is one trusted list.
type List struct {
	Type      string
	Territory string
	// Operator is the name of the scheme operator, in English where given.
	Operator string
	Version  int
	Sequence int
	// Issued and NextUpdate are zero when the list does not say; a list
	// without a next update is closed.
	Issued     time.Time
	NextUpdate time.Time
	Pointers   []Pointer
	Providers  []Provider
}

// Pointer is a list's pointer to another list.
type Pointer struct {
	Location  string
	Territory string
	Type      string
	MIMEType  string
	// Certificates are those the other list may be signed with, in DER as the
	// list gives them.
	Certificates [][]byte
}

// Provider is a trust service provider.
type Provider struct {
	Name     string
	Services []Service
}

// Service is a trust service: what holds now, and what held before.
type Service struct {
	Instance
	// History is the earlier states, newest first.
	History []Instance
}

// Instance is the state of a service from a point in time on.
type Instance struct {
	Type   string
	Name   string
	Status string
	Since  time.Time
	// Certificates identify the service, in DER as the list gives them. An
	// earlier state may give none.
	Certificates [][]byte
	// The certificates that can be read, which are those that can anchor a
	// path.
	parsed []*pkix.Certificate
	// AdditionalInformation holds the URIs of the additional service
	// information extensions.
	AdditionalInformation []string
	// Qualifications amend what certificates under the service say of
	// themselves.
	Qualifications []QualificationElement
	// Unprocessed is set when a critical extension was not understood, and the
	// information is therefore not to be used.
	Unprocessed bool
}

// At returns the state of the service at t, false when it did not exist yet.
func (s *Service) At(t time.Time) (*Instance, bool) {
	if !s.Since.After(t) {
		return &s.Instance, true
	}
	for i := range s.History {
		if !s.History[i].Since.After(t) {
			return &s.History[i], true
		}
	}
	return nil, false
}

// QualificationElement gives qualifiers to the certificates its criteria pick
// out.
type QualificationElement struct {
	// Qualifiers are URIs such as ".../SvcInfoExt/QCWithQSCD".
	Qualifiers []string
	Criteria   Criteria
}

// Criteria is a condition on a certificate.
type Criteria struct {
	// Assert is "all", "atLeastOne" or "none".
	Assert string
	// KeyUsage lists sets of key usage bits and their required values.
	KeyUsage []map[string]bool
	// Policies lists sets of certificate policies, all of one set wanted.
	Policies [][]string
	// SubjectAttributes and Purposes are sets of attribute types of the
	// subject and of extended key usages.
	SubjectAttributes [][]string
	Purposes          [][]string
	// Lists are nested criteria.
	Lists []Criteria
	// Unknown is set for a criterion that is not understood.
	Unknown bool
}

// Limits bounds the reading of a list. A zero field means the default given
// beside it.
type Limits struct {
	MaxSize          int64 // octets of one list. Default 64 MiB.
	MaxServices      int   // services of one list. Default 20000.
	MaxHistory       int   // earlier states of one service. Default 256.
	MaxCertificates  int   // certificates of one service or pointer. Default 64.
	MaxCriteriaDepth int   // nesting of criteria lists. Default 8.
	MaxPointers      int   // pointers to other lists. Default 256.
}

func (l Limits) withDefaults() Limits {
	def := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	if l.MaxSize <= 0 {
		l.MaxSize = 64 << 20
	}
	def(&l.MaxServices, 20000)
	def(&l.MaxHistory, 256)
	def(&l.MaxCertificates, 64)
	def(&l.MaxCriteriaDepth, 8)
	def(&l.MaxPointers, 256)
	return l
}

func formatError(msg string) error { return errs.New(errs.ErrFormat, "trustlist: "+msg) }
func limited(what string) error    { return errs.New(errs.ErrLimit, "trustlist: "+what+" limit exceeded") }

// trimmed returns s without the white space XML puts around values.
func trimmed(s string) string { return strings.Trim(s, " \t\r\n") }
