package online

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"sync"

	"recursiveai.org/go/onecrypto/internal/errs"
)

// Exchange is one recorded request and its answer. Request headers are not
// kept, but URLs are, and response bodies are kept whole: these hold whatever
// secrets a service answers with, such as OAuth access tokens, signing
// activation data and key-server management tokens. Treat a recording of such
// exchanges as a credential, and record them only against test accounts.
type Exchange struct {
	Method string `json:"method"`
	URL    string `json:"url"`
	// BodySHA256 is the hash of the request body.
	BodySHA256 []byte      `json:"request_body_sha256"`
	Status     int         `json:"status"`
	Header     http.Header `json:"headers,omitempty"`
	Body       []byte      `json:"body,omitempty"`
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (Exchange) String() string { return "online.Exchange" }

// GoString does the same for %#v.
func (v Exchange) GoString() string { return v.String() }

// Recording is a list of exchanges, to be written by [Options.Record] and
// served by [Options.Replay]. It marshals to and from JSON. It is safe for
// concurrent use; do not change the fields while a fetcher uses it.
type Recording struct {
	Exchanges []Exchange `json:"exchanges"`
	// IgnoreBody matches requests whatever their body, for those that carry a
	// fresh nonce.
	IgnoreBody bool `json:"-"`

	mu     sync.Mutex
	served map[int]bool
}

const (
	maxRecording = 256 << 20
	maxExchanges = 1 << 16
)

// MarshalJSON writes the recording.
func (r *Recording) MarshalJSON() ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return json.Marshal(struct {
		Exchanges []Exchange `json:"exchanges"`
	}{r.Exchanges})
}

// ParseRecording reads a recording written as JSON, of at most 256 MiB.
func ParseRecording(data []byte) (*Recording, error) {
	if len(data) > maxRecording {
		return nil, errs.New(errs.ErrLimit, "online: recording too large")
	}
	r := &Recording{}
	if err := json.Unmarshal(data, r); err != nil {
		return nil, errs.Wrap(errs.ErrFormat, "online: malformed recording", err)
	}
	if len(r.Exchanges) > maxExchanges {
		return nil, errs.New(errs.ErrLimit, "online: too many exchanges")
	}
	for _, e := range r.Exchanges {
		if e.Status < 100 || e.Status > 999 || e.Method == "" || e.URL == "" {
			return nil, errs.New(errs.ErrFormat, "online: malformed recording")
		}
	}
	return r, nil
}

func (r *Recording) add(res *http.Response, body []byte) {
	req := res.Request
	if req == nil {
		return
	}
	h := res.Header.Clone()
	h.Del("Set-Cookie")
	var sent []byte
	if req.GetBody != nil {
		if b, err := req.GetBody(); err == nil {
			sent, _ = io.ReadAll(b)
		}
	}
	sum := sha256.Sum256(sent)
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.Exchanges) < maxExchanges {
		r.Exchanges = append(r.Exchanges, Exchange{Method: req.Method, URL: req.URL.String(), BodySHA256: sum[:],
			Status: res.StatusCode, Header: h, Body: bytes.Clone(body)})
	}
}

// answer serves the first matching exchange not yet served, and the last
// matching one once all have been.
func (r *Recording) answer(req *http.Request, body []byte) (*http.Response, error) {
	sum := sha256.Sum256(body)
	u := req.URL.String()
	r.mu.Lock()
	defer r.mu.Unlock()
	found := -1
	for i, e := range r.Exchanges {
		if e.Method == req.Method && e.URL == u && (r.IgnoreBody || bytes.Equal(e.BodySHA256, sum[:])) {
			found = i
			if !r.served[i] {
				break
			}
		}
	}
	if found < 0 {
		return nil, errors.New("no recorded exchange for this request")
	}
	if r.served == nil {
		r.served = map[int]bool{}
	}
	r.served[found] = true
	e := r.Exchanges[found]
	h := e.Header.Clone()
	if h == nil {
		h = http.Header{}
	}
	return &http.Response{StatusCode: e.Status, Header: h, Request: req, ContentLength: int64(len(e.Body)),
		Body: io.NopCloser(bytes.NewReader(slices.Clone(e.Body)))}, nil
}
