// Package online fetches what the rest of the module only reads: issuer
// certificates, revocation lists, OCSP answers, time-stamps and OpenPGP keys.
// It also probes a TLS server for the key-exchange groups it accepts. Nothing
// is fetched unless a call asks for it: constructing a value does no I/O.
//
// # The network guard
//
// Many addresses come from untrusted data: a certificate names where its
// issuer, its revocation list and its OCSP responder are, and a mail address
// names its key directory. A [Fetcher] therefore treats every URL as untrusted
// unless the request says [Request.Trusted], and refuses to connect to
// loopback, private, link-local, shared, multicast and other special-purpose
// addresses, cloud metadata services among them. The check is made on the
// address that is dialled, after name resolution, so a name that resolves
// differently from one lookup to the next gains nothing. Every redirect is
// untrusted, whoever wrote the first URL. [Guard.Permit] opens chosen ranges,
// such as an internal responder; [Guard.AllowPrivateAddresses] turns the
// address rules off. Proxies are not used for untrusted URLs, because the
// address checked would be the proxy's.
//
// Only http and https URLs without user information are fetched. Each fetch is
// bounded in size, time and redirects.
//
// # Trust
//
// What a server sends proves nothing by being received. Certificates are
// candidates for path building; revocation lists and OCSP answers must be
// verified, for example by package validate or ocsp; a key found in a
// directory is only the key the directory chose to give.
//
// # Errors
//
// A failure to fetch is an [*Error] that matches [ErrFetch]. Data that arrives
// but cannot be read matches the module's format or limit categories instead.
package online
