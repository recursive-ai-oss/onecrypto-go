package acme

import (
	"context"
	"io"
	"net/http"
	"strconv"
	"sync"

	"recursiveai.org/go/onecrypto/online/internal/enroll"
)

// HTTP01Handler is a [Solver] for http-01 that is also the [http.Handler]
// that answers the authority (RFC 8555 8.3). It opens no port: serve it on
// port 80 of the names being proven, on its own or under the pattern
// "/.well-known/acme-challenge/".
//
// It answers GET and HEAD for the paths of the solutions presented to it and
// not yet cleaned up, and nothing else: no file is read. The zero value is
// ready to use, it is safe for concurrent use and it must not be copied after
// first use.
type HTTP01Handler struct {
	mu      sync.RWMutex
	answers map[string]string
}

// Present publishes the answer. It fails for a solution of another challenge
// type.
func (h *HTTP01Handler) Present(_ context.Context, s Solution) error {
	if s.Type != HTTP01 || s.HTTPPath == "" {
		return enroll.Unsupported("acme: HTTP01Handler answers http-01 challenges only")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.answers == nil {
		h.answers = map[string]string{}
	}
	h.answers[s.HTTPPath] = s.HTTPBody
	return nil
}

// CleanUp withdraws the answer.
func (h *HTTP01Handler) CleanUp(_ context.Context, s Solution) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.answers, s.HTTPPath)
	return nil
}

// ServeHTTP answers a challenge request, and 404 for any other path.
func (h *HTTP01Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	h.mu.RLock()
	body, ok := h.answers[r.URL.Path]
	h.mu.RUnlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method == http.MethodGet {
		io.WriteString(w, body)
	}
}
