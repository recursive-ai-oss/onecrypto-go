package openpgp

// Finding keys by mail address: Web Key Directory URLs and the responses of
// directories and key servers. Nothing is fetched here.

import (
	"bytes"
	"crypto/sha1"
	"encoding/base32"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

// WKDLocation is where one method of the Web Key Directory keeps what it says
// about a mail address.
type WKDLocation struct {
	Key, Policy, SubmissionAddress string
}

// zBase32 is the encoding of draft-koch-openpgp-webkey-service 3.1.
var zBase32 = base32.NewEncoding("ybndrfg8ejkmcpqxot1uwisza345h769").WithPadding(base32.NoPadding)

// lowerASCII maps A to Z and nothing else.
func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

func equalFoldASCII(a, b string) bool { return lowerASCII(a) == lowerASCII(b) }

// splitAddress checks the two parts of a mail address enough that neither can
// change the meaning of a URL it is put into.
func splitAddress(address string) (local, domain string, err error) {
	bad := malformed("mail address")
	at := strings.LastIndexByte(address, '@')
	if at <= 0 || len(address) > 320 || !utf8.ValidString(address) || strings.ContainsFunc(address, unicode.IsControl) {
		return "", "", bad
	}
	local, domain = address[:at], strings.ToLower(address[at+1:])
	for _, label := range strings.Split(domain, ".") {
		if label == "" || strings.ContainsFunc(label, func(r rune) bool {
			return r != '-' && r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r) && !unicode.IsMark(r)
		}) {
			return "", "", bad
		}
	}
	return local, domain, nil
}

// WKD maps a mail address to the URLs of the advanced and the direct method of
// the Web Key Directory (draft-koch-openpgp-webkey-service 3.1). A domain
// outside ASCII is written in its Punycode form, lower-cased but not otherwise
// normalized.
func WKD(address string) (advanced, direct WKDLocation, err error) {
	local, domain, err := splitAddress(address)
	if err != nil {
		return advanced, direct, err
	}
	labels := strings.Split(domain, ".")
	for i, l := range labels {
		if strings.ContainsFunc(l, func(r rune) bool { return r >= utf8.RuneSelf }) {
			p, ok := punycode(l)
			if !ok {
				return advanced, direct, malformed("mail address")
			}
			labels[i] = "xn--" + p
		}
	}
	host := strings.Join(labels, ".")
	sum := sha1.Sum([]byte(lowerASCII(local)))
	query := "?l=" + strings.ReplaceAll(url.QueryEscape(local), "+", "%20")
	location := func(base string) WKDLocation {
		return WKDLocation{
			Key:               base + "/hu/" + zBase32.EncodeToString(sum[:]) + query,
			Policy:            base + "/policy",
			SubmissionAddress: base + "/submission-address",
		}
	}
	return location("https://openpgpkey." + host + "/.well-known/openpgpkey/" + host),
		location("https://" + host + "/.well-known/openpgpkey"), nil
}

// WKDURLs maps a mail address to the Web Key Directory URLs of its key, the
// advanced method's and the direct method's. See [WKD]. Nothing is fetched.
func WKDURLs(address string) (advanced, direct string, err error) {
	a, d, err := WKD(address)
	return a.Key, d.Key, err
}

// punycode encodes one label (RFC 3492).
func punycode(label string) (string, bool) {
	const base, tmin, tmax, skew, damp = 36, 1, 26, 38, 700
	runes := []rune(label)
	if len(runes) > 63 {
		return "", false
	}
	var out []byte
	for _, r := range runes {
		if r < utf8.RuneSelf {
			out = append(out, byte(r))
		}
	}
	basic := len(out)
	if basic > 0 {
		out = append(out, '-')
	}
	digit := func(d int) byte { return "abcdefghijklmnopqrstuvwxyz0123456789"[d] }
	n, delta, bias := 128, 0, 72
	for done := basic; done < len(runes); delta, n = delta+1, n+1 {
		next := int(unicode.MaxRune) + 1
		for _, r := range runes {
			if int(r) >= n {
				next = min(next, int(r))
			}
		}
		delta += (next - n) * (done + 1)
		n = next
		for _, r := range runes {
			if int(r) < n {
				delta++
			}
			if int(r) != n {
				continue
			}
			q := delta
			for k := base; ; k += base {
				t := min(max(k-bias, tmin), tmax)
				if q < t {
					break
				}
				out = append(out, digit(t+(q-t)%(base-t)))
				q = (q - t) / (base - t)
			}
			out = append(out, digit(q))
			if done == basic {
				delta /= damp
			} else {
				delta /= 2
			}
			delta += delta / (done + 1)
			k := 0
			for delta > (base-tmin)*tmax/2 {
				delta /= base - tmin
				k += base
			}
			bias = k + (base-tmin+1)*delta/(delta+skew)
			delta = 0
			done++
		}
	}
	return string(out), len(out) <= 59
}

// LookupOptions says what was asked of a key directory or server.
type LookupOptions struct {
	// Address, if set, keeps the certificates with a user ID of this mail
	// address, compared without regard to ASCII case, and removes their other
	// user IDs.
	Address string
	// ID, if set, keeps the certificates with a key of this fingerprint or
	// key ID, whole.
	ID []byte
	// KeepThirdParty keeps the certifications others made. By default they
	// are removed, so that a directory cannot be used to flood a certificate.
	KeepThirdParty bool
	// Limits bounds the response; zero fields mean the defaults.
	Limits policy.Limits
}

const armoredPublicKey = "-----BEGIN PGP PUBLIC KEY BLOCK-----"

// ReadLookupResponse takes from the answer of a Web Key Directory, a key
// server or a web page the certificates that answer what was asked: binary
// certificates, or armored public key blocks anywhere in text. A response with
// secret key data is refused. None matching gives an empty keyring.
//
// Nothing here says that a certificate belongs to who it names: self-signatures
// are checked when a key is judged, and a directory can hand out any key.
func ReadLookupResponse(response []byte, opts *LookupOptions) (Keyring, error) {
	var o LookupOptions
	if opts != nil {
		o = *opts
	}
	l := o.Limits.WithDefaults()
	if int64(len(response)) > l.MaxContentSize {
		return nil, limited("response size")
	}
	var ring Keyring
	if len(response) > 0 && response[0]&0x80 != 0 {
		var err error
		if ring, err = certificates(response, l); err != nil {
			return nil, err
		}
	} else {
		blocks := 0
		for rest := response; ; blocks++ {
			i := bytes.Index(rest, []byte(armoredPublicKey))
			if i < 0 {
				break
			}
			if blocks >= 64 {
				return nil, limited("armored block count")
			}
			end := bytes.Index(rest[i:], []byte("-----END PGP PUBLIC KEY BLOCK-----"))
			if end < 0 {
				return nil, malformed("armor: no end")
			}
			end += i + len("-----END PGP PUBLIC KEY BLOCK-----")
			a, err := packet.DecodeArmor(rest[i:end], nil)
			if err != nil {
				return nil, err
			}
			r, err := certificates(a.Data, l)
			if err != nil {
				return nil, err
			}
			ring, rest = append(ring, r...), rest[end:]
		}
		if ring == nil {
			return nil, malformed("response: no public key")
		}
	}
	var out Keyring
	for _, c := range ring {
		if c.HasSecret() {
			return nil, malformed("response: it holds secret keys")
		}
		if len(o.ID) > 0 && c.Key(o.ID) == nil {
			continue
		}
		kept, err := filtered(c, o.Address, o.KeepThirdParty)
		if err != nil {
			return nil, err
		}
		if kept != nil {
			out = append(out, kept)
		}
	}
	return out, nil
}

// filtered returns c with only the user IDs of the address, if one is given,
// and without what others signed unless that is kept. It is nil when no user
// ID has the address.
func filtered(c *Certificate, address string, keepThirdParty bool) (*Certificate, error) {
	list, err := components(c.packets)
	if err != nil {
		return nil, err
	}
	j := judge{cert: c}
	found := false
	var kept []*component
	for _, x := range list {
		if address != "" && (x.id[0] == 'u' || x.id[0] == 'a') {
			u := UserID{ID: x.id[1:]}
			if x.id[0] == 'a' || !equalFoldASCII(u.Email(), address) {
				continue
			}
			found = true
		}
		if !keepThirdParty {
			// Revocations of keys stay: a designated revoker's is one.
			x.sigs = slices.DeleteFunc(x.sigs, func(f *packet.Framed) bool {
				s, ok := f.Packet.(*packet.Signature)
				return ok && s.Type != packet.SigKeyRevocation && s.Type != packet.SigSubkeyRevocation && !j.selfSignature(s)
			})
		}
		kept = append(kept, x)
	}
	if address != "" && !found {
		return nil, nil
	}
	return certificateOf(flatten(kept))
}
