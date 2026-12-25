package faults

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/sergiught/auth0-mock/internal/journal"
)

// Middleware applies the newest matching rule. With redact set, a call a rule
// answers is flagged for redaction, as the stored Management API does for its
// own calls.
func Middleware(s *Store, routes chi.Routes, redact bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			pattern := sync.OnceValue(func() string { return routePattern(routes, r) })
			isPath := func(path string) bool {
				return path == r.URL.Path || path == r.URL.EscapedPath() || path == pattern()
			}
			if !s.Applies(r.Method, isPath) {
				next.ServeHTTP(w, r)
				return
			}
			rule := s.Take(r.Method, isPath, params(r, readBody(r)))
			if rule == nil {
				next.ServeHTTP(w, r)
				return
			}

			claim := func() {
				if redact {
					journal.MarkRedact(r.Context())
				}
				journal.MarkFault(r.Context(), pattern())
			}
			if !wait(w, r, rule.Delay) {
				claim()
				panic(http.ErrAbortHandler)
			}
			switch {
			case rule.Drop:
				claim()
				panic(http.ErrAbortHandler)
			case rule.Status != 0:
				claim()
				answer(w, rule)
			default:
				next.ServeHTTP(w, r)
			}
		})
	}
}

// errReader returns the already-read bytes and then the original read error,
// so downstream handlers see the same failure as without the rules.
type errReader struct {
	r   *bytes.Reader
	err error
}

func (e *errReader) Read(p []byte) (int, error) {
	if e.r.Len() > 0 {
		return e.r.Read(p)
	}
	return 0, e.err
}

// readBody reads the whole request body and puts it back for the next reader.
// It returns nil when the body could not be read in full.
func readBody(r *http.Request) []byte {
	if r.Body == nil {
		return nil
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		r.Body = io.NopCloser(&errReader{r: bytes.NewReader(body), err: err})
		return nil
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	return body
}

// params collects what a rule's match is compared with: the query values, and
// the fields of a form body or of a JSON object body.
func params(r *http.Request, body []byte) url.Values {
	out := r.URL.Query()
	if t, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); t == "application/x-www-form-urlencoded" {
		// A malformed pair is left out, the others still count.
		form, _ := url.ParseQuery(string(body))
		for k, v := range form {
			out[k] = append(out[k], v...)
		}
		return out
	}
	addJSONFields(out, body)
	return out
}

// addJSONFields adds the top-level strings, numbers and booleans of a JSON
// object body to out. A number keeps the text it was sent as.
func addJSONFields(out url.Values, body []byte) {
	if !json.Valid(body) {
		return
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var fields map[string]any
	if dec.Decode(&fields) != nil {
		return
	}
	for k, v := range fields {
		switch v := v.(type) {
		case string:
			out.Add(k, v)
		case json.Number:
			out.Add(k, v.String())
		case bool:
			out.Add(k, strconv.FormatBool(v))
		}
	}
}

// wait sleeps for delay, if there is one, and reports false when the client
// left first.
func wait(w http.ResponseWriter, r *http.Request, delay string) bool {
	d, err := time.ParseDuration(delay)
	if err != nil {
		return true // No delay: Validate refuses any other unparsable value.
	}
	// The delay may outlast the server's write deadline: lift it. A writer
	// without deadlines returns an error and has nothing to lift.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-r.Context().Done():
		return false
	}
}

// answer writes the rule's response in place of the real one.
func answer(w http.ResponseWriter, rule *Rule) {
	for k, v := range rule.Headers {
		// Vary is additive so the CORS middleware's Vary: Origin survives.
		if http.CanonicalHeaderKey(k) == "Vary" {
			w.Header().Add(k, v)
			continue
		}
		w.Header().Set(k, v)
	}
	if len(rule.Body) > 0 && w.Header().Get("Content-Type") == "" {
		w.Header().Set("Content-Type", "application/json")
	}
	w.WriteHeader(rule.Status)
	// A failed write means the client is gone: there is nothing left to do.
	_, _ = w.Write(rule.Body) //nolint:gosec // The body is what the operator registered; sending it as given is the point of the rule.
}
