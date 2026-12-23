// Package acme gets certificates from a certification authority that speaks
// ACME (RFC 8555), with IP identifiers (RFC 8738), the TLS-ALPN challenge
// (RFC 8737) and renewal information (RFC 9773).
//
// [GetCertificate] is the whole exchange in one call. A [Client] is the
// protocol step by step.
//
// The library opens no port and writes no record to answer a challenge: it
// works out what has to be published and hands it to a [Solver]. For http-01,
// [HTTP01Handler] is a Solver to serve from your own server.
//
// # What is checked
//
// The directory URL is the caller's. Every URL the server then names must be
// https and passes the network guard of package online, so a certification
// authority on a private network needs its addresses in online.Guard.Permit.
// A downloaded chain must hold certificates only (RFC 8555 11.4), and its
// first certificate must hold the requested key and exactly the requested
// names. A certificate signed with SHA-1 is refused unless allowed, one signed
// with MD5 always. The chain is not validated against any trust anchor.
//
// The transport's TLS verification is what identifies the server. Account keys
// sign locally and are never sent.
//
// # Errors
//
// A refusal by the server is a [*Problem] or an *online.Error; both match
// online.ErrRejected. An answer that cannot be read matches
// onecrypto.ErrFormat, one that does not prove what it claims
// onecrypto.ErrTampered, and an exceeded bound onecrypto.ErrLimit.
package acme
