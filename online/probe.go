package online

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
)

// Support says whether a server accepts a key-exchange group.
type Support int

// The answers.
const (
	// SupportUnknown means the probe got no usable answer.
	SupportUnknown Support = iota
	Supported
	NotSupported
)

// String returns "unknown", "supported" or "not-supported".
func (s Support) String() string {
	switch s {
	case Supported:
		return "supported"
	case NotSupported:
		return "not-supported"
	}
	return "unknown"
}

// The TLS Supported Groups code points (IANA registry).
const (
	groupP256   = 0x0017
	groupP384   = 0x0018
	groupP521   = 0x0019
	groupX25519 = 0x001d
	groupX448   = 0x001e
)

var probeGroups = []struct {
	name   string
	id     uint16
	hybrid bool
}{
	{"X25519MLKEM768", 0x11ec, true},
	{"SecP256r1MLKEM768", 0x11eb, true},
	{"SecP384r1MLKEM1024", 0x11ed, true},
	{"MLKEM768", 0x0201, false},
	{"MLKEM1024", 0x0202, false},
}

func groupName(id uint16) string {
	for _, g := range probeGroups {
		if g.id == id {
			return g.name
		}
	}
	switch id {
	case groupP256:
		return "secp256r1"
	case groupP384:
		return "secp384r1"
	case groupP521:
		return "secp521r1"
	case groupX25519:
		return "x25519"
	case groupX448:
		return "x448"
	}
	return "0x" + strconv.FormatUint(uint64(id), 16)
}

// TLSProbe asks a TLS server which key-exchange groups it accepts, the
// post-quantum ones in particular. It completes one handshake to report the
// protocol and certificates, then sends TLS 1.3 ClientHellos and reads only the
// server's first answer to each. The host is the caller's choice, so the guard
// does not apply unless Guarded is set; set it when the host comes from
// outside.
type TLSProbe struct {
	Fetcher *Fetcher
	// Timeout bounds each connection. Default 5 s.
	Timeout time.Duration
	// Guarded applies the fetcher's guard to the host.
	Guarded bool
}

// TLSReport is what a probe found.
type TLSReport struct {
	// Groups maps X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024,
	// MLKEM768 and MLKEM1024 to whether the server accepts each.
	Groups map[string]Support
	// Preferred is the group the server chose when offered X25519MLKEM768,
	// x25519 and secp256r1 with a key share for x25519 only, or "".
	Preferred string
	// HybridPQ is true when a hybrid post-quantum group is supported.
	HybridPQ bool
	// Protocol and CipherSuite are those of the handshake, and Certificates
	// what the server presented. They are zero when the handshake failed.
	Protocol, CipherSuite uint16
	Certificates          []*x509.Certificate
	// Trusted is true when the certificates verify for the host against the
	// fetcher's roots.
	Trusted bool
}

// Probe connects to host and port. The report is never nil; the error says why
// the server could not be reached or would not complete a handshake.
func (p *TLSProbe) Probe(ctx context.Context, host string, port int) (*TLSReport, error) {
	r := &TLSReport{Groups: map[string]Support{}}
	for _, g := range probeGroups {
		r.Groups[g.name] = SupportUnknown
	}
	if host == "" || len(host) > 253 || port < 1 || port > 65535 {
		return r, errs.New(errs.ErrFormat, "online: invalid host or port")
	}
	f := orShared(p.Fetcher)
	address := net.JoinHostPort(host, strconv.Itoa(port))
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	next := f.opts.DialContext
	if next == nil {
		next = (&net.Dialer{}).DialContext
	}
	dial := f.dialer(next, p.Guarded)
	unreachable := false
	connect := func(use func(context.Context, net.Conn) error) error {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		conn, err := dial(ctx, "tcp", address)
		if err != nil {
			unreachable = true
			return f.classify(ctx, nil, err, NetworkError)
		}
		defer conn.Close()
		deadline, _ := ctx.Deadline()
		conn.SetDeadline(deadline)
		stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })
		defer stop()
		return use(ctx, conn)
	}

	name := host
	if _, ok := literal(host); ok {
		name = ""
	}
	// The handshake only looks: what is presented is reported, and its trust
	// is judged separately below.
	config := &tls.Config{ServerName: name, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}
	var roots *x509.CertPool
	if f.opts.TLSConfig != nil {
		roots = f.opts.TLSConfig.RootCAs
	}
	err := connect(func(ctx context.Context, conn net.Conn) error {
		c := tls.Client(conn, config)
		if err := c.HandshakeContext(ctx); err != nil {
			return failure(NetworkError, nil, err)
		}
		state := c.ConnectionState()
		r.Protocol, r.CipherSuite, r.Certificates = state.Version, state.CipherSuite, state.PeerCertificates
		if len(r.Certificates) > 0 {
			intermediates := x509.NewCertPool()
			for _, i := range r.Certificates[1:] {
				intermediates.AddCert(i)
			}
			_, err := r.Certificates[0].Verify(x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: intermediates})
			r.Trusted = err == nil
		}
		return nil
	})

	if unreachable {
		return r, err
	}

	ask := func(groups []uint16, share []byte) (group uint16, answer Support) {
		hello := clientHello(name, groups, share)
		connect(func(_ context.Context, conn net.Conn) error {
			if _, err := conn.Write(hello); err != nil {
				return err
			}
			group, answer = readServerHello(conn)
			return nil
		})
		return group, answer
	}
	for _, g := range probeGroups {
		if ctx.Err() != nil {
			return r, ctx.Err()
		}
		group, answer := ask([]uint16{g.id}, nil)
		if answer == Supported && group != g.id {
			answer = SupportUnknown
		}
		r.Groups[g.name] = answer
		r.HybridPQ = r.HybridPQ || g.hybrid && answer == Supported
	}
	key, keyErr := ecdh.X25519().GenerateKey(rand.Reader)
	if keyErr != nil {
		return r, keyErr
	}
	if group, answer := ask([]uint16{0x11ec, groupX25519, groupP256}, key.PublicKey().Bytes()); answer == Supported {
		r.Preferred = groupName(group)
	}
	if ctx.Err() != nil {
		return r, ctx.Err()
	}
	return r, err
}

func literal(host string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(host)
	return a, err == nil
}

// vector appends b behind its length of n bytes.
func vector(out []byte, n int, b []byte) []byte {
	for i := n - 1; i >= 0; i-- {
		out = append(out, byte(len(b)>>(8*i)))
	}
	return append(out, b...)
}

// clientHello is a TLS 1.3 ClientHello record (RFC 8446 4.1.2) offering the
// groups, with a key share for x25519 if one is given and otherwise none, which
// asks the server to name the group it wants (4.2.8).
func clientHello(serverName string, groups []uint16, x25519 []byte) []byte {
	var random [64]byte
	rand.Read(random[:])
	var ext []byte
	extension := func(id uint16, body []byte) {
		ext = vector(binary.BigEndian.AppendUint16(ext, id), 2, body)
	}
	uint16s := func(list ...uint16) []byte {
		var b []byte
		for _, v := range list {
			b = binary.BigEndian.AppendUint16(b, v)
		}
		return b
	}
	if serverName != "" {
		entry := vector([]byte{0}, 2, []byte(serverName))
		extension(0, vector(nil, 2, entry))
	}
	extension(43, vector(nil, 1, uint16s(0x0304)))
	extension(10, vector(nil, 2, uint16s(groups...)))
	extension(13, vector(nil, 2, uint16s(0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805, 0x0806,
		0x0401, 0x0501, 0x0601, 0x0904, 0x0905, 0x0906)))
	var shares []byte
	if x25519 != nil {
		shares = vector(uint16s(groupX25519), 2, x25519)
	}
	extension(51, vector(nil, 2, shares))

	body := append([]byte{3, 3}, random[:32]...)
	body = vector(body, 1, random[32:])
	body = vector(body, 2, uint16s(0x1301, 0x1302, 0x1303))
	body = vector(body, 1, []byte{0})
	body = vector(body, 2, ext)
	return vector([]byte{22, 3, 1}, 2, vector([]byte{1}, 3, body))
}

const maxHandshake = 64 << 10

// readServerHello reads records until the first handshake message is whole.
func readServerHello(r io.Reader) (group uint16, answer Support) {
	var message []byte
	for records := 0; records < 16; records++ {
		var head [5]byte
		if _, err := io.ReadFull(r, head[:]); err != nil {
			return 0, SupportUnknown
		}
		n := int(binary.BigEndian.Uint16(head[3:]))
		if n == 0 || n > 1<<14+256 {
			return 0, SupportUnknown
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(r, body); err != nil {
			return 0, SupportUnknown
		}
		switch head[0] {
		case 21:
			// handshake_failure, illegal_parameter, protocol_version and
			// insufficient_security are answers to the offer.
			if n == 2 {
				switch body[1] {
				case 40, 47, 70, 71:
					return 0, NotSupported
				}
			}
			return 0, SupportUnknown
		case 22:
			message = append(message, body...)
		default:
			return 0, SupportUnknown
		}
		if len(message) < 4 {
			continue
		}
		size := int(message[1])<<16 | int(message[2])<<8 | int(message[3])
		if message[0] != 2 || size > maxHandshake {
			return 0, SupportUnknown
		}
		if len(message) >= 4+size {
			group, err := selectedGroup(message[4 : 4+size])
			switch {
			case errors.Is(err, errOlderTLS):
				return 0, NotSupported
			case err != nil:
				return 0, SupportUnknown
			}
			return group, Supported
		}
	}
	return 0, SupportUnknown
}

var errOlderTLS = errors.New("not TLS 1.3")

// selectedGroup reads the group of a ServerHello or HelloRetryRequest body.
func selectedGroup(b []byte) (uint16, error) {
	bad := errs.New(errs.ErrFormat, "online: malformed ServerHello")
	take := func(n int) []byte {
		if n < 0 || n > len(b) {
			b = nil
			return nil
		}
		out := b[:n]
		b = b[n:]
		return out
	}
	number := func(n int) int {
		v := -1
		if x := take(n); x != nil {
			v = 0
			for _, c := range x {
				v = v<<8 | int(c)
			}
		}
		return v
	}
	take(2 + 32)        // version, random
	take(number(1))     // session id
	if take(3) == nil { // cipher suite, compression
		return 0, bad
	}
	if len(b) == 0 {
		return 0, errOlderTLS
	}
	if number(2) != len(b) {
		return 0, bad
	}
	var group, version int
	for len(b) > 0 {
		id := number(2)
		data := take(number(2))
		if id < 0 || data == nil {
			return 0, bad
		}
		switch {
		case id == 43 && len(data) == 2:
			version = int(binary.BigEndian.Uint16(data))
		case id == 51 && len(data) >= 2:
			group = int(binary.BigEndian.Uint16(data))
		}
	}
	if version != 0x0304 || group == 0 {
		return 0, errOlderTLS
	}
	return uint16(group), nil
}
