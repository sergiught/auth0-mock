package faults

import (
	"bytes"
	"encoding/json"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/sergiught/auth0-mock/internal/journal"
)

// Middleware applies the newest matching rule. With redact set, an /api/v2/
// call a rule answers is flagged for redaction, as the stored Management API does for its
// own calls.
func Middleware(s *Store, routes chi.Routes, redact bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			pattern := sync.OnceValue(func() string { return routePattern(routes, r) })
			// A call no route serves keeps its 404 or 405 and uses up no rule.
			isPath := func(path string) bool {
				return pattern() != "" && (path == pattern() || samePath(path, r.URL.EscapedPath()))
			}
			if !s.Applies(r.Method, isPath) {
				next.ServeHTTP(w, r)
				return
			}
			body, err := journal.ReadBody(r)
			if err != nil {
				// Fields of a body that cannot be read match nothing. A rule that
				// asks for none still takes the call, as an outage would.
				body = nil
			}
			rule := s.Take(r.Method, isPath, params(r, body))
			if rule == nil {
				next.ServeHTTP(w, r)
				return
			}

			claim := func() {
				if redact && strings.HasPrefix(r.URL.Path, "/api/v2/") {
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

// samePath compares two paths segment by segment, each one unescaped: a rule
// may write an ID as auth0|x or auth0%7Cx, and a %2F stays part of its ID.
func samePath(a, b string) bool {
	return slices.EqualFunc(strings.Split(a, "/"), strings.Split(b, "/"), func(x, y string) bool {
		return unescape(x) == unescape(y)
	})
}

// unescape returns segment as it is when it holds an invalid escape.
func unescape(segment string) string {
	if s, err := url.PathUnescape(segment); err == nil {
		return s
	}
	return segment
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
