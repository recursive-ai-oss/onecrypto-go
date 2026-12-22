package online

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"time"
)

// Resolver looks up the addresses of a host. [net.Resolver] implements it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// DialFunc opens a connection, like [net.Dialer.DialContext].
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

const (
	maxResponseHeaderBytes = 64 << 10
	maxAddresses           = 16
	// net/http lets a dial outlive the request that started it, so dials and
	// handshakes need bounds of their own.
	connectTimeout = 30 * time.Second
)

func (f *Fetcher) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a}, nil
	}
	list, err := f.resolver.LookupNetIP(ctx, "ip", host)
	if err == nil && len(list) == 0 {
		err = &net.DNSError{Err: "no address", Name: host, IsNotFound: true}
	}
	return list, err
}

// dialer returns a DialContext function that resolves with the fetcher's
// resolver and, when guarded, connects only to addresses the guard passes.
func (f *Fetcher) dialer(next DialFunc, guarded bool) DialFunc {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		ctx, done := context.WithTimeout(ctx, connectTimeout)
		defer done()
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		list, err := f.lookup(ctx, host)
		if err != nil {
			return nil, err
		}
		// One refused address refuses the name: an answer that mixes public
		// and internal addresses is not an honest one.
		if guarded {
			for _, a := range list {
				if f.guard.Blocked(a) {
					return nil, &Error{Reason: AddressBlocked, Err: errors.New(a.String())}
				}
			}
		}
		list = list[:min(len(list), maxAddresses)]
		var first error
		for i, a := range list {
			attempt, cancel := ctx, context.CancelFunc(func() {})
			if deadline, ok := ctx.Deadline(); ok && i+1 < len(list) {
				// Leave time for the addresses that follow.
				attempt, cancel = context.WithTimeout(ctx, max(time.Until(deadline)/time.Duration(len(list)-i), time.Second))
			}
			conn, err := next(attempt, network, net.JoinHostPort(a.Unmap().String(), port))
			cancel()
			if err != nil {
				if first == nil {
					first = err
				}
				continue
			}
			// A caller's dialer may have gone somewhere else.
			if t, ok := conn.RemoteAddr().(*net.TCPAddr); ok && guarded {
				if to := t.AddrPort().Addr(); f.guard.Blocked(to) {
					conn.Close()
					return nil, &Error{Reason: AddressBlocked, Err: errors.New(to.String())}
				}
			}
			return conn, nil
		}
		return nil, first
	}
}

// transports returns the round trippers for trusted and for untrusted URLs.
// They are separate so that a pooled connection opened without the guard is
// never used for a URL that needs it. guarded is nil when the caller's round
// tripper cannot be made to obey the guard.
func (f *Fetcher) transports(o *Options) (trusted, guarded http.RoundTripper) {
	var base *http.Transport
	switch t := o.Transport.(type) {
	case nil:
		base = &http.Transport{IdleConnTimeout: 30 * time.Second}
	case *http.Transport:
		base = t.Clone()
	default:
		if o.TransportChecksAddresses || f.guard.AllowPrivateAddresses {
			return t, t
		}
		return t, nil
	}
	next := o.DialContext
	if next == nil {
		next = base.DialContext
	}
	if next == nil {
		next = (&net.Dialer{}).DialContext
	}
	base.DisableCompression = true
	if base.TLSHandshakeTimeout <= 0 {
		base.TLSHandshakeTimeout = connectTimeout
	}
	base.MaxResponseHeaderBytes = maxResponseHeaderBytes
	if o.TLSConfig != nil {
		base.TLSClientConfig = o.TLSConfig.Clone()
	}

	open := base.Clone()
	open.DialContext = f.dialer(next, false)
	// Cloning sets up HTTP/2 on base, which leaves "h2" among the protocols the
	// TLS configuration offers. A transport with a dialer of its own speaks it
	// only when told to.
	open.ForceAttemptHTTP2 = true

	strict := base.Clone()
	strict.DialContext = f.dialer(next, true)
	// Each of these would connect without the check.
	strict.Proxy = nil
	strict.DialTLSContext = nil
	//lint:ignore SA1019 a deprecated DialTLS a caller set would still be used
	strict.DialTLS = nil
	// HTTP/1.1 only, so that no other connection pool takes part.
	strict.ForceAttemptHTTP2 = false
	strict.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	if c := strict.TLSClientConfig; c != nil {
		c = c.Clone()
		// A URL taken from untrusted data does not get to ask who we are.
		c.Certificates, c.GetClientCertificate, c.NextProtos = nil, nil, nil
		// Nor to resume a session in which the caller's transport said so.
		c.ClientSessionCache = nil
		strict.TLSClientConfig = c
	}
	return open, strict
}
