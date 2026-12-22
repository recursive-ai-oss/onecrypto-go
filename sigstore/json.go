package sigstore

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/policy"
)

// defaultDocumentSize bounds a JSON document when the limits do not.
const defaultDocumentSize = 32 << 20

func malformed(what string) error { return errs.New(errs.ErrFormat, "sigstore: malformed "+what) }

func overLimit(what string) error {
	return errs.New(errs.ErrLimit, "sigstore: too many or too large: "+what)
}

// parseJSON reads one JSON value. encoding/json keeps the last of two members
// with one name and matches struct fields without regard to case, so that two
// readers could see two documents; this reader refuses a repeated name and the
// callers compare names exactly.
func parseJSON(data []byte, limits policy.Limits, what string) (any, error) {
	size := limits.MaxContentSize
	if size <= 0 {
		size = defaultDocumentSize
	}
	if int64(len(data)) > size {
		return nil, overLimit(what + " size")
	}
	limits = limits.WithDefaults()
	if !utf8.Valid(data) || !json.Valid(data) {
		return nil, malformed(what + ": not JSON")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	count := 0
	var value func(depth int) (any, error)
	value = func(depth int) (any, error) {
		if depth > limits.MaxDepth {
			return nil, overLimit(what + " nesting")
		}
		if count++; count > limits.MaxElements {
			return nil, overLimit(what + " values")
		}
		t, err := d.Token()
		if err != nil {
			return nil, malformed(what)
		}
		switch t {
		case json.Delim('{'):
			m := map[string]any{}
			for d.More() {
				k, err := d.Token()
				name, ok := k.(string)
				if err != nil || !ok {
					return nil, malformed(what)
				}
				if _, dup := m[name]; dup {
					return nil, malformed(what + ": a member appears twice")
				}
				if m[name], err = value(depth + 1); err != nil {
					return nil, err
				}
			}
			_, err = d.Token()
			return m, err
		case json.Delim('['):
			a := []any{}
			for d.More() {
				v, err := value(depth + 1)
				if err != nil {
					return nil, err
				}
				a = append(a, v)
			}
			_, err = d.Token()
			return a, err
		}
		return t, nil
	}
	v, err := value(1)
	if err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, malformed(what + ": data after the value")
	}
	return v, nil
}

// reader takes fields out of a parsed document and remembers the first
// failure, so that a structure can be read without a check after every field.
// A null member counts as absent, as in the protobuf JSON mapping.
type reader struct {
	what string
	err  error
}

func (r *reader) fail(field string) {
	if r.err == nil {
		r.err = malformed(r.what + ": " + field)
	}
}

// object requires v to be an object with no members other than names. An
// unknown member could change what the others mean, so it is not skipped.
func (r *reader) object(v any, field string, names ...string) map[string]any {
	m, ok := v.(map[string]any)
	if !ok {
		r.fail(field + " is not an object")
		return map[string]any{}
	}
	for k := range m {
		if !slices.Contains(names, k) {
			r.fail(field + " has an unknown member")
		}
	}
	return m
}

// member reads an optional object; ok is false when it is absent.
func (r *reader) member(m map[string]any, key string, names ...string) (map[string]any, bool) {
	if m[key] == nil {
		return map[string]any{}, false
	}
	return r.object(m[key], key, names...), true
}

func (r *reader) need(m map[string]any, key string, names ...string) map[string]any {
	o, ok := r.member(m, key, names...)
	if !ok {
		r.fail(key + " is missing")
	}
	return o
}

func (r *reader) text(m map[string]any, key string) string {
	if m[key] == nil {
		return ""
	}
	s, ok := m[key].(string)
	if !ok {
		r.fail(key + " is not a string")
	}
	return s
}

func (r *reader) needText(m map[string]any, key string) string {
	s := r.text(m, key)
	if s == "" {
		r.fail(key + " is missing")
	}
	return s
}

// octets reads a base64 field, standard alphabet with padding.
func (r *reader) octets(m map[string]any, key string) []byte {
	b, ok := decodeBase64(r.text(m, key))
	if !ok {
		r.fail(key + " is not base64")
	}
	return b
}

func (r *reader) needOctets(m map[string]any, key string) []byte {
	b := r.octets(m, key)
	if len(b) == 0 {
		r.fail(key + " is missing")
	}
	return b
}

func decodeBase64(s string) ([]byte, bool) {
	// The decoder skips line breaks, which have no place here.
	if strings.ContainsAny(s, "\r\n") {
		return nil, false
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	return b, err == nil
}

// count reads a non-negative 64-bit integer, written as a string or, as the
// protobuf JSON mapping also allows, a number. Absent means zero.
func (r *reader) count(m map[string]any, key string) int64 {
	var s string
	switch v := m[key].(type) {
	case nil:
		return 0
	case string:
		s = v
	case json.Number:
		s = v.String()
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 || strconv.FormatInt(n, 10) != s {
		r.fail(key + " is not a non-negative integer")
		return 0
	}
	return n
}

// list reads an optional array of at most limit values.
func (r *reader) list(m map[string]any, key string, limit int) []any {
	if m[key] == nil {
		return nil
	}
	a, ok := m[key].([]any)
	if !ok {
		r.fail(key + " is not an array")
	}
	if len(a) > limit {
		if r.err == nil {
			r.err = overLimit(r.what + ": " + key)
		}
		return nil
	}
	return a
}

func (r *reader) moment(m map[string]any, key string) time.Time {
	s := r.text(m, key)
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || t.IsZero() {
		r.fail(key + " is not a time")
	}
	return t
}
