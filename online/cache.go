package online

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CacheMode says how a response is cached.
type CacheMode int

// The modes.
const (
	// NoCache fetches every time.
	NoCache CacheMode = iota
	// HTTPCache follows RFC 9111 as a private cache, for GET requests.
	HTTPCache
	// ContentCache reuses a stored response for the same method, URL and body
	// for as long as Request.Reusable accepts it, whatever HTTP says. It is for
	// signed data that carries its own dates.
	ContentCache
)

// CacheEntry is a stored response.
type CacheEntry struct {
	Status int
	Header http.Header
	Body   []byte
	// Requested and Received are the times of the fetch.
	Requested, Received time.Time
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (CacheEntry) String() string { return "online.CacheEntry" }

// GoString does the same for %#v.
func (v CacheEntry) GoString() string { return v.String() }

// Cache stores responses under opaque keys. Do not share one between fetchers
// whose guards differ: a stored answer is served without connecting. It must be safe for concurrent
// use, and must not change an entry it was given. What it returns is judged as
// the server's answer would be, but its dates are believed.
type Cache interface {
	Get(key string) (CacheEntry, bool)
	Put(key string, e CacheEntry)
}

// MemoryCache is a [Cache] in memory that drops the oldest entries first.
type MemoryCache struct {
	mu         sync.Mutex
	entries    map[string]CacheEntry
	order      []string
	size       int64
	maxEntries int
	maxBytes   int64
}

// NewMemoryCache returns a cache of at most maxEntries responses whose bodies
// total at most maxBytes. Zero means 1024 entries and 64 MiB.
func NewMemoryCache(maxEntries int, maxBytes int64) *MemoryCache {
	if maxEntries <= 0 {
		maxEntries = 1024
	}
	if maxBytes <= 0 {
		maxBytes = 64 << 20
	}
	return &MemoryCache{entries: map[string]CacheEntry{}, maxEntries: maxEntries, maxBytes: maxBytes}
}

// Get returns the entry stored under key.
func (c *MemoryCache) Get(key string) (CacheEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	return e, ok
}

// Put stores e under key. An entry larger than the whole cache is not stored.
func (c *MemoryCache) Put(key string, e CacheEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if old, ok := c.entries[key]; ok {
		c.size -= int64(len(old.Body))
		delete(c.entries, key)
		c.order = slices.DeleteFunc(c.order, func(k string) bool { return k == key })
	}
	if int64(len(e.Body)) > c.maxBytes {
		return
	}
	c.entries[key] = e
	c.order = append(c.order, key)
	c.size += int64(len(e.Body))
	for len(c.order) > c.maxEntries || c.size > c.maxBytes {
		c.size -= int64(len(c.entries[c.order[0]].Body))
		delete(c.entries, c.order[0])
		c.order = c.order[1:]
	}
}

// cacheKey covers everything that may change the answer. Trust is part of it,
// so that what a trusted URL fetched from an internal host is not handed to an
// untrusted one.
func cacheKey(r *Request, method string, u *url.URL) string {
	h := sha256.New()
	add := func(s string) {
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(s))))
		h.Write([]byte(s))
	}
	add(strconv.Itoa(int(r.Cache)))
	add(strconv.FormatBool(r.Trusted))
	add(method)
	add(u.String())
	names := make([]string, 0, len(r.Header))
	for n := range r.Header {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		add(n)
		add(strings.Join(r.Header[n], "\x00"))
	}
	add("")
	add(string(r.Body))
	return hex.EncodeToString(h.Sum(nil))
}

func directives(h http.Header) map[string]string {
	out := map[string]string{}
	for _, line := range h.Values("Cache-Control") {
		for _, d := range strings.Split(line, ",") {
			name, value, _ := strings.Cut(strings.TrimSpace(d), "=")
			out[strings.ToLower(name)] = strings.Trim(value, `"`)
		}
	}
	return out
}

func storable(h http.Header) bool {
	_, no := directives(h)["no-store"]
	return !no && h.Get("Vary") != "*"
}

const maxAge = 1 << 31

func seconds(s string) (time.Duration, bool) {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return time.Duration(min(n, maxAge)) * time.Second, true
}

// lifetime is the freshness lifetime of RFC 9111 4.2.1.
func (e *CacheEntry) lifetime() time.Duration {
	cc := directives(e.Header)
	if _, ok := cc["no-cache"]; ok {
		return 0
	}
	if v, ok := cc["max-age"]; ok {
		d, _ := seconds(v)
		return d
	}
	date := e.date()
	if v := e.Header.Get("Expires"); v != "" {
		t, err := http.ParseTime(v)
		if err != nil {
			return 0
		}
		return t.Sub(date)
	}
	// RFC 9111 4.2.2: a tenth of the age of the content, at most a day here.
	if t, err := http.ParseTime(e.Header.Get("Last-Modified")); err == nil {
		return min(date.Sub(t)/10, 24*time.Hour)
	}
	return 0
}

func (e *CacheEntry) date() time.Time {
	if t, err := http.ParseTime(e.Header.Get("Date")); err == nil {
		return t
	}
	return e.Received
}

// fresh applies the age calculation of RFC 9111 4.2.3.
func (e *CacheEntry) fresh(now time.Time) bool {
	age, _ := seconds(e.Header.Get("Age"))
	initial := max(e.Received.Sub(e.date()), age+e.Received.Sub(e.Requested), 0)
	return initial+max(now.Sub(e.Received), 0) < e.lifetime()
}

func (e *CacheEntry) mayServeStale() bool {
	cc := directives(e.Header)
	_, must := cc["must-revalidate"]
	_, never := cc["no-cache"]
	return !must && !never
}

// conditional adds the validators of e to a copy of h.
func (e *CacheEntry) conditional(h http.Header) http.Header {
	out := h.Clone()
	if out == nil {
		out = http.Header{}
	}
	if v := e.Header.Get("ETag"); v != "" {
		out.Set("If-None-Match", v)
	}
	if v := e.Header.Get("Last-Modified"); v != "" {
		out.Set("If-Modified-Since", v)
	}
	return out
}

// revalidated is e after a 304 answer (RFC 9111 4.3.4).
func (e *CacheEntry) revalidated(h http.Header, sent, received time.Time) CacheEntry {
	merged := e.Header.Clone()
	merged.Del("Age")
	merged.Del("Date")
	for name, values := range h {
		if name != "Content-Length" {
			merged[name] = slices.Clone(values)
		}
	}
	return CacheEntry{Status: e.Status, Header: merged, Body: e.Body, Requested: sent, Received: received}
}

func (e *CacheEntry) response() *Response {
	return &Response{Status: e.Status, Header: e.Header.Clone(), Body: bytes.Clone(e.Body), FromCache: true}
}
