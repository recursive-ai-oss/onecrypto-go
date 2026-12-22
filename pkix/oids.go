package pkix

import "encoding/asn1"

// Extension identifiers this package reads (RFC 5280, RFC 3739, RFC 6960).
var (
	oidSubjectKeyID             = asn1.ObjectIdentifier{2, 5, 29, 14}
	oidKeyUsage                 = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidSubjectAltName           = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidIssuerAltName            = asn1.ObjectIdentifier{2, 5, 29, 18}
	oidBasicConstraints         = asn1.ObjectIdentifier{2, 5, 29, 19}
	oidCRLNumber                = asn1.ObjectIdentifier{2, 5, 29, 20}
	oidReasonCode               = asn1.ObjectIdentifier{2, 5, 29, 21}
	oidInvalidityDate           = asn1.ObjectIdentifier{2, 5, 29, 24}
	oidDeltaCRLIndicator        = asn1.ObjectIdentifier{2, 5, 29, 27}
	oidIssuingDistributionPoint = asn1.ObjectIdentifier{2, 5, 29, 28}
	oidCertificateIssuer        = asn1.ObjectIdentifier{2, 5, 29, 29}
	oidNameConstraints          = asn1.ObjectIdentifier{2, 5, 29, 30}
	oidCRLDistributionPoints    = asn1.ObjectIdentifier{2, 5, 29, 31}
	oidCertificatePolicies      = asn1.ObjectIdentifier{2, 5, 29, 32}
	oidPolicyMappings           = asn1.ObjectIdentifier{2, 5, 29, 33}
	oidAuthorityKeyID           = asn1.ObjectIdentifier{2, 5, 29, 35}
	oidPolicyConstraints        = asn1.ObjectIdentifier{2, 5, 29, 36}
	oidExtKeyUsage              = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidFreshestCRL              = asn1.ObjectIdentifier{2, 5, 29, 46}
	oidInhibitAnyPolicy         = asn1.ObjectIdentifier{2, 5, 29, 54}
	oidAuthorityInfoAccess      = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 1}
	oidQCStatements             = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 3}
	oidSubjectInfoAccess        = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 11}
	oidOCSPBasic                = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}
	oidOCSPNonce                = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 2}
	oidOCSPNoCheck              = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 5}
)

// Access methods of the information access extensions (RFC 5280 4.2.2).
var (
	OIDAccessOCSP      = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1}
	OIDAccessCAIssuers = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 2}
)
