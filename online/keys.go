package online

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/packet"
)

const (
	maxKeyBody        = 2 << 20
	maxIndexBody      = 8 << 20
	maxWKDPolicy      = 16 << 10
	maxSubmission     = 1 << 10
	maxLocalPart      = 64
	defaultVKSServer  = "https://keys.openpgp.org"
	maxVKSAddresses   = 32
	maxArmorBlocks    = 64
	maxIndexKeys      = 10000
	maxIndexUserIDs   = 1000
	maxIndexLineBytes = 64 << 10
)

var (
	// ErrInvalidQuery means the address, search or server is not usable;
	// nothing was sent.
	ErrInvalidQuery = errs.New(errs.ErrFormat, "online: invalid key query")
	// ErrEmptyResponse means the server answered success with no data.
	ErrEmptyResponse = errs.New(errs.ErrFormat, "online: empty answer")
	// ErrPolicyMissing means a Web Key Directory was required to have a policy
	// file and has none.
	ErrPolicyMissing = errs.New(errs.ErrPolicy, "online: the key directory has no policy file")
	// ErrSecretKey means an upload was refused because it holds, or may hold,
	// a secret key. Nothing was sent.
	ErrSecretKey = errs.New(errs.ErrPolicy, "online: refusing to upload secret key data")
)

// KeyResponse is what a key directory or server sent for a query. A server can
// send any key: [KeyResponse.Certificates] keeps those that answer the query,
// and nothing shows that a key belongs to who it names.
type KeyResponse struct {
	Data []byte

	address string
	id      []byte
}

// Certificates reads the certificates in the response that match what was
// asked: the mail address, or the fingerprint or key ID. See
// openpgp.ReadLookupResponse, to which opts is passed; its Address and ID are
// taken from the query when opts leaves them empty.
func (r *KeyResponse) Certificates(opts *openpgp.LookupOptions) (openpgp.Keyring, error) {
	var o openpgp.LookupOptions
	if opts != nil {
		o = *opts
	}
	if o.Address == "" {
		o.Address = r.address
	}
	if len(o.ID) == 0 {
		o.ID = r.id
	}
	return openpgp.ReadLookupResponse(r.Data, &o)
}

func keyResponse(res *Response) (*KeyResponse, error) {
	if len(res.Body) == 0 {
		return nil, ErrEmptyResponse
	}
	return &KeyResponse{Data: res.Body}, nil
}

// WKDMethod is one of the two places a Web Key Directory may be.
type WKDMethod string

// The methods.
const (
	WKDAdvanced WKDMethod = "advanced"
	WKDDirect   WKDMethod = "direct"
)

// WKD looks keys up in the Web Key Directory of a mail address's domain
// (draft-koch-openpgp-webkey-service). The domain comes from an address anyone
// can write, so these URLs are untrusted, and they are https only. The zero
// value is ready to use.
type WKD struct {
	Fetcher *Fetcher
	// RequirePolicy asks for the policy file first and gives up without it.
	RequirePolicy bool
	// FallbackOnFailure turns to the direct method after any failure of the
	// advanced one, not only when its host name does not exist.
	FallbackOnFailure bool
}

// WKDResult is the outcome of a lookup.
type WKDResult struct {
	// Tried lists the methods asked, in order.
	Tried []WKDMethod
	// Key is nil when the lookup failed.
	Key *KeyResponse
}

func wkdLocations(address string) (advanced, direct openpgp.WKDLocation, err error) {
	if at := strings.LastIndexByte(address, '@'); at > maxLocalPart {
		return advanced, direct, ErrInvalidQuery
	}
	advanced, direct, err = openpgp.WKD(address)
	if err != nil {
		return advanced, direct, ErrInvalidQuery
	}
	return advanced, direct, nil
}

// noSuchHost reports whether the failure is that the name asked for does not
// exist, not one met after a redirect.
func noSuchHost(err error, asked string) bool {
	var fe *Error
	var dns *net.DNSError
	if !errors.As(err, &fe) || !errors.As(err, &dns) || !dns.IsNotFound {
		return false
	}
	u, parseErr := url.Parse(asked)
	v, parseErr2 := url.Parse(fe.URL)
	return parseErr == nil && parseErr2 == nil && u.Host == v.Host
}

// ask tries the advanced location and, when it may, the direct one
// (draft-koch-openpgp-webkey-service 3.1: a server that does not answer is no
// reason to fall back; a name that does not exist is).
func (w *WKD) ask(ctx context.Context, address string, pick func(openpgp.WKDLocation) string, limit int64) (*Response, []WKDMethod, error) {
	advanced, direct, err := wkdLocations(address)
	if err != nil {
		return nil, nil, err
	}
	var tried []WKDMethod
	var res *Response
	for _, m := range []struct {
		method WKDMethod
		at     openpgp.WKDLocation
	}{{WKDAdvanced, advanced}, {WKDDirect, direct}} {
		tried = append(tried, m.method)
		if w.RequirePolicy {
			_, err = w.Fetcher.Do(ctx, &Request{URL: m.at.Policy, RequireHTTPS: true, MaxResponseBytes: maxWKDPolicy})
			if errors.Is(err, ErrNotFound) {
				return nil, tried, ErrPolicyMissing
			}
		}
		if !w.RequirePolicy || err == nil {
			res, err = w.Fetcher.Do(ctx, &Request{URL: pick(m.at), RequireHTTPS: true, MaxResponseBytes: limit})
		}
		if err == nil || ctx.Err() != nil || m.method == WKDDirect {
			break
		}
		var fe *Error
		if !noSuchHost(err, pick(m.at)) && !noSuchHost(err, m.at.Policy) && !(w.FallbackOnFailure && errors.As(err, &fe)) {
			break
		}
	}
	return res, tried, err
}

// Lookup fetches the key of a mail address. The result is never nil; on
// failure it still says what was tried.
func (w *WKD) Lookup(ctx context.Context, address string) (*WKDResult, error) {
	res, tried, err := w.ask(ctx, address, func(l openpgp.WKDLocation) string { return l.Key }, maxKeyBody)
	out := &WKDResult{Tried: tried}
	if err != nil {
		return out, err
	}
	if out.Key, err = keyResponse(res); err != nil {
		return out, err
	}
	out.Key.address = address
	return out, nil
}

// WKDPolicy is the policy file of a directory
// (draft-koch-openpgp-webkey-service 4.5).
type WKDPolicy struct {
	MailboxOnly, DANEOnly, AuthSubmit bool
	// ProtocolVersion is zero when not given.
	ProtocolVersion   int
	SubmissionAddress string
	// Keywords holds every keyword, lower-cased, with its value or "".
	Keywords map[string]string
}

func parseWKDPolicy(data []byte) *WKDPolicy {
	p := &WKDPolicy{Keywords: map[string]string{}}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		name, value, _ := strings.Cut(line, ":")
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" || strings.ContainsAny(name, " \t<>=") {
			continue
		}
		value = strings.TrimSpace(value)
		p.Keywords[name] = value
		switch name {
		case "mailbox-only":
			p.MailboxOnly = true
		case "dane-only":
			p.DANEOnly = true
		case "auth-submit":
			p.AuthSubmit = true
		case "protocol-version":
			p.ProtocolVersion, _ = strconv.Atoi(value)
		case "submission-address":
			p.SubmissionAddress = value
		}
	}
	return p
}

// Policy fetches the policy file of the address's domain. The error matches
// [ErrNotFound] when there is none; an empty file is a valid policy.
func (w *WKD) Policy(ctx context.Context, address string) (*WKDPolicy, error) {
	plain := &WKD{Fetcher: w.Fetcher, FallbackOnFailure: w.FallbackOnFailure}
	res, _, err := plain.ask(ctx, address, func(l openpgp.WKDLocation) string { return l.Policy }, maxWKDPolicy)
	if err != nil {
		return nil, err
	}
	return parseWKDPolicy(res.Body), nil
}

// SubmissionAddress fetches the address keys are sent to by mail
// (draft-koch-openpgp-webkey-service 4.1): a file with one mail address.
func (w *WKD) SubmissionAddress(ctx context.Context, address string) (string, error) {
	plain := &WKD{Fetcher: w.Fetcher, FallbackOnFailure: w.FallbackOnFailure}
	res, _, err := plain.ask(ctx, address, func(l openpgp.WKDLocation) string { return l.SubmissionAddress }, maxSubmission)
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(res.Body))
	if s == "" {
		return "", ErrEmptyResponse
	}
	if _, _, err := openpgp.WKD(s); err != nil || strings.ContainsAny(s, " \t\r\n<>") {
		return "", errs.New(errs.ErrFormat, "online: the submission address file does not hold one address")
	}
	return s, nil
}

// serverURL reads a key server: hkps://host, hkp://host, an http or https URL
// without path or query, or a bare host name, which means https.
func serverURL(server string) (string, error) {
	if !strings.Contains(server, "://") {
		server = "https://" + server
	}
	u, err := url.Parse(server)
	if err != nil || u.Host == "" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || u.Opaque != "" || u.Path != "" && u.Path != "/" {
		return "", ErrInvalidQuery
	}
	switch u.Scheme {
	case "http", "https":
	case "hkps":
		u.Scheme = "https"
	case "hkp":
		u.Scheme = "http"
		if u.Port() == "" {
			u.Host += ":11371"
		}
	default:
		return "", ErrInvalidQuery
	}
	return u.Scheme + "://" + u.Host, nil
}

// HKP is a client of the HTTP Keyserver Protocol
// (draft-gallagher-openpgp-hkp, the /pks interface).
type HKP struct {
	Fetcher *Fetcher
	// Server is hkps://host, hkp://host, an http or https URL without a path,
	// or a host name. It is the program's configuration, so the guard does not
	// apply to it.
	Server string
}

func (h *HKP) lookup(ctx context.Context, op, search string, limit int64) (*Response, error) {
	base, err := serverURL(h.Server)
	if err != nil {
		return nil, err
	}
	if search == "" || len(search) > 1024 {
		return nil, ErrInvalidQuery
	}
	q := url.Values{"op": {op}, "options": {"mr"}, "fingerprint": {"on"}, "search": {search}}
	return h.Fetcher.Do(ctx, &Request{URL: base + "/pks/lookup?" + q.Encode(), Trusted: true, MaxResponseBytes: limit})
}

// Get asks for keys (op=get). The search is a mail address, other text of a
// user ID, or "0x" and a fingerprint or key ID in hexadecimal.
func (h *HKP) Get(ctx context.Context, search string) (*KeyResponse, error) {
	res, err := h.lookup(ctx, "get", search, maxKeyBody)
	if err != nil {
		return nil, err
	}
	out, err := keyResponse(res)
	if err != nil {
		return nil, err
	}
	if digits, ok := strings.CutPrefix(search, "0x"); ok {
		out.id, _ = hex.DecodeString(digits)
	} else if strings.Contains(search, "@") {
		out.address = search
	}
	return out, nil
}

// HKPKey is one key of a server's index. It is the server's claim.
type HKPKey struct {
	// KeyID is the fingerprint or key ID as written.
	KeyID string
	// Algorithm is the OpenPGP public-key algorithm, and Bits the key size;
	// zero when not given.
	Algorithm, Bits int
	// Created and Expires are zero when not given.
	Created, Expires time.Time
	Revoked          bool
	UserIDs          []string
}

func parseHKPIndex(data []byte) ([]HKPKey, error) {
	bad := errs.New(errs.ErrFormat, "online: not a machine-readable key index")
	if len(data) > maxIndexBody {
		return nil, errs.New(errs.ErrLimit, "online: key index too large")
	}
	keys := []HKPKey{}
	seen := false
	unescape := func(s string) string {
		if v, err := url.PathUnescape(s); err == nil {
			return v
		}
		return s
	}
	unix := func(s string) time.Time {
		if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 && n < 1<<40 {
			return time.Unix(n, 0).UTC()
		}
		return time.Time{}
	}
	for rest := string(data); rest != ""; {
		var line string
		line, rest, _ = strings.Cut(rest, "\n")
		line = strings.TrimSuffix(line, "\r")
		if len(line) > maxIndexLineBytes {
			continue
		}
		f := strings.Split(line, ":")
		for len(f) < 7 {
			f = append(f, "")
		}
		switch f[0] {
		case "info":
			seen = true
		case "pub":
			seen = true
			if len(keys) == maxIndexKeys {
				return nil, errs.New(errs.ErrLimit, "online: too many keys in the index")
			}
			k := HKPKey{KeyID: f[1], Created: unix(f[4]), Expires: unix(f[5]), Revoked: strings.Contains(f[6], "r")}
			k.Algorithm, _ = strconv.Atoi(f[2])
			k.Bits, _ = strconv.Atoi(f[3])
			keys = append(keys, k)
		case "uid":
			if n := len(keys); n > 0 && len(keys[n-1].UserIDs) < maxIndexUserIDs {
				keys[n-1].UserIDs = append(keys[n-1].UserIDs, unescape(f[1]))
			}
		}
	}
	if !seen {
		return nil, bad
	}
	return keys, nil
}

func (h *HKP) index(ctx context.Context, op, search string) ([]HKPKey, error) {
	res, err := h.lookup(ctx, op, search, maxIndexBody)
	if err != nil {
		return nil, err
	}
	if len(res.Body) == 0 {
		return nil, ErrEmptyResponse
	}
	return parseHKPIndex(res.Body)
}

// Index lists the keys matching search (op=index).
func (h *HKP) Index(ctx context.Context, search string) ([]HKPKey, error) {
	return h.index(ctx, "index", search)
}

// VerboseIndex is Index with op=vindex, which the protocol's draft deprecates.
func (h *HKP) VerboseIndex(ctx context.Context, search string) ([]HKPKey, error) {
	return h.index(ctx, "vindex", search)
}

// publicOnly refuses key text that holds secret key packets, or armor that
// cannot be read to find out.
func publicOnly(keytext string) error {
	if len(keytext) > maxKeyBody {
		return errs.New(errs.ErrLimit, "online: key text too large")
	}
	if strings.Contains(strings.ToUpper(keytext), "PRIVATE KEY BLOCK") {
		return ErrSecretKey
	}
	secret := func(data []byte) bool {
		r := packet.NewReader(bytes.NewReader(data))
		for {
			h, body, err := r.Next()
			if err != nil {
				return false
			}
			if h.Tag == packet.TagSecretKey || h.Tag == packet.TagSecretSubkey {
				return true
			}
			if _, err := io.Copy(io.Discard, body); err != nil {
				return false
			}
		}
	}
	data := []byte(keytext)
	if len(data) > 0 && data[0]&0x80 != 0 {
		if secret(data) {
			return ErrSecretKey
		}
		// Text may follow a byte order mark: look for armor as well.
	}
	const begin = "-----BEGIN PGP"
	for blocks := 0; ; blocks++ {
		i := bytes.Index(data, []byte(begin))
		if i < 0 {
			return nil
		}
		if blocks == maxArmorBlocks {
			return ErrSecretKey
		}
		a, err := packet.DecodeArmor(data[i:], nil)
		if err != nil || secret(a.Data) {
			return ErrSecretKey
		}
		data = data[i+len(begin):]
	}
}

// post sends an upload. It follows no redirect: what is sent stays with the
// server it was meant for.
func post(ctx context.Context, f *Fetcher, to, contentType string, body []byte) (*Response, error) {
	return f.Do(ctx, &Request{Method: http.MethodPost, URL: to, Trusted: true, Body: body, MaxRedirects: -1,
		Header: http.Header{"Content-Type": {contentType}}, MaxResponseBytes: maxProtocolBody})
}

// Upload submits an ASCII-armored public key (POST /pks/add). Key text holding
// secret key data is refused before anything is sent.
func (h *HKP) Upload(ctx context.Context, keytext string) error {
	base, err := serverURL(h.Server)
	if err != nil {
		return err
	}
	if err := publicOnly(keytext); err != nil {
		return err
	}
	_, err = post(ctx, h.Fetcher, base+"/pks/add", "application/x-www-form-urlencoded",
		[]byte(url.Values{"keytext": {keytext}}.Encode()))
	return err
}

// VKS is a client of the Verifying Keyserver interface of keys.openpgp.org.
// The service limits how often it may be asked: see [ErrRateLimited].
type VKS struct {
	Fetcher *Fetcher
	// Server is the service, https://keys.openpgp.org if empty. It is the
	// program's configuration, so the guard does not apply to it.
	Server string
}

func (v *VKS) base() (string, error) {
	if v.Server == "" {
		return defaultVKSServer, nil
	}
	return serverURL(v.Server)
}

func (v *VKS) get(ctx context.Context, path string) (*KeyResponse, error) {
	base, err := v.base()
	if err != nil {
		return nil, err
	}
	res, err := v.Fetcher.Do(ctx, &Request{URL: base + "/vks/v1/" + path, Trusted: true, MaxResponseBytes: maxKeyBody})
	if err != nil {
		return nil, err
	}
	return keyResponse(res)
}

func (v *VKS) byHex(ctx context.Context, kind, query string, lengths ...int) (*KeyResponse, error) {
	id, err := hex.DecodeString(query)
	ok := false
	for _, n := range lengths {
		ok = ok || len(query) == n
	}
	if err != nil || !ok {
		return nil, ErrInvalidQuery
	}
	out, err := v.get(ctx, kind+"/"+strings.ToUpper(query))
	if err != nil {
		return nil, err
	}
	out.id = id
	return out, nil
}

// ByFingerprint asks for the key with a fingerprint of 40 or 64 hexadecimal
// digits.
func (v *VKS) ByFingerprint(ctx context.Context, fingerprint string) (*KeyResponse, error) {
	return v.byHex(ctx, "by-fingerprint", fingerprint, 40, 64)
}

// ByKeyID asks for the key with a key ID of 16 hexadecimal digits.
func (v *VKS) ByKeyID(ctx context.Context, keyID string) (*KeyResponse, error) {
	return v.byHex(ctx, "by-keyid", keyID, 16)
}

// ByEmail asks for the key published for a mail address.
func (v *VKS) ByEmail(ctx context.Context, address string) (*KeyResponse, error) {
	if address == "" || len(address) > 320 || address == "." || address == ".." {
		return nil, ErrInvalidQuery
	}
	out, err := v.get(ctx, "by-email/"+url.PathEscape(address))
	if err != nil {
		return nil, err
	}
	out.address = address
	return out, nil
}

// VKSStatus is the answer to an upload or a verification request.
type VKSStatus struct {
	Fingerprint string `json:"key_fpr"`
	// Token authorizes RequestVerify for this key. It is a secret.
	Token string `json:"token"`
	// Addresses maps each mail address of the key to "unpublished",
	// "published", "revoked" or "pending".
	Addresses map[string]string `json:"status"`
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (VKSStatus) String() string { return "online.VKSStatus" }

// GoString does the same for %#v.
func (v VKSStatus) GoString() string { return v.String() }

// MarshalJSON leaves the token out. Read [VKSStatus.Token] to keep it.
func (v VKSStatus) MarshalJSON() ([]byte, error) {
	type plain VKSStatus
	v.Token = ""
	return json.Marshal(plain(v))
}

func (v *VKS) call(ctx context.Context, path string, request any) (*VKSStatus, error) {
	base, err := v.base()
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	res, err := post(ctx, v.Fetcher, base+"/vks/v1/"+path, "application/json", body)
	if err != nil {
		return nil, err
	}
	var s VKSStatus
	if err := json.Unmarshal(res.Body, &s); err != nil || s.Fingerprint == "" {
		// The decoder's error can quote the token.
		return nil, errs.New(errs.ErrFormat, "online: malformed answer from the key server")
	}
	return &s, nil
}

// Upload submits an ASCII-armored public key. Key text holding secret key data
// is refused before anything is sent. Nothing is published by mail address
// until the address is verified.
func (v *VKS) Upload(ctx context.Context, keytext string) (*VKSStatus, error) {
	if err := publicOnly(keytext); err != nil {
		return nil, err
	}
	return v.call(ctx, "upload", map[string]string{"keytext": keytext})
}

// RequestVerify has the service send verification mail to at most 32 addresses
// of an uploaded key. Locales, such as "de_DE", choose the mail's language.
func (v *VKS) RequestVerify(ctx context.Context, token string, addresses []string, locales ...string) (*VKSStatus, error) {
	if token == "" || len(addresses) == 0 || len(addresses) > maxVKSAddresses {
		return nil, ErrInvalidQuery
	}
	request := struct {
		Token     string   `json:"token"`
		Addresses []string `json:"addresses"`
		Locale    []string `json:"locale,omitempty"`
	}{token, addresses, locales}
	return v.call(ctx, "request-verify", request)
}
