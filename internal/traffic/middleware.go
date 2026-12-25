package traffic

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/sergiught/auth0-mock/internal/namespace"
)

var authPrefixes = []string{
	"/oauth", "/authorize", "/userinfo", "/u", "/activate", "/mfa",
	"/passwordless", "/v2/logout", "/oidc/logout", "/dbconnections", "/.well-known",
}

func hasPathPrefix(path, prefix string) bool {
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

func classify(path string) Kind {
	switch {
	case hasPathPrefix(path, "/api/v2"):
		return KindMgmt
	case hasPathPrefix(path, "/admin0"):
		return KindAdmin
	}

	for _, p := range authPrefixes {
		if hasPathPrefix(path, p) {
			return KindAuth
		}
	}

	return KindOther
}

// excluded reports whether a request is left out of the log: the log's own
// API, read-only admin calls and the UI, docs and probe endpoints.
func excluded(method, path string) bool {
	if hasPathPrefix(path, "/admin0/traffic") {
		return true
	}

	if hasPathPrefix(path, "/admin0") && (method == http.MethodGet || method == http.MethodHead) {
		return true
	}

	for _, p := range []string{"/ui", "/docs"} {
		if hasPathPrefix(path, p) {
			return true
		}
	}

	if path == "/" && method == http.MethodGet {
		return true
	}

	switch path {
	case "/healthz", "/readyz", "/openapi.json", "/openapi.yaml", "/favicon.ico":
		return true
	}

	return false
}

// escapedIfDifferent returns the escaped request path when it differs from the
// decoded path, and "" when they are the same.
func escapedIfDifferent(path, rawPath string) string {
	if rawPath == "" {
		rawPath = (&url.URL{Path: path}).EscapedPath()
	}

	if rawPath == path {
		return ""
	}

	return rawPath
}

// teeBody copies what the handler reads, up to MaxBody+1 bytes, and counts
// the total. It never reads on its own.
type teeBody struct {
	io.ReadCloser
	buf   []byte
	total int64
}

func (t *teeBody) Read(p []byte) (int, error) {
	n, err := t.ReadCloser.Read(p)
	if n > 0 {
		t.total += int64(n)

		if room := MaxBody + 1 - len(t.buf); room > 0 {
			t.buf = append(t.buf, p[:min(n, room)]...)
		}
	}

	return n, err
}

// recorder captures status, headers and the start of the response body, and
// calls commit at the first header write, write or flush.
//
// Unless the response is streaming, it also holds written bytes back while the
// total is at most MaxBody, so that the entry can be added before the client has
// the whole answer. A larger answer goes straight through and is logged after
// the handler returns.
type recorder struct {
	http.ResponseWriter
	once      sync.Once
	commit    func(status int)
	status    int
	headers   http.Header
	body      []byte
	total     int64
	streaming bool
	sent      int // How much of body has been written through.
}

func (rec *recorder) start(status int) {
	rec.once.Do(func() {
		rec.status = status
		rec.headers = rec.Header().Clone()
		rec.streaming = strings.HasPrefix(rec.headers.Get("Content-Type"), "text/event-stream")
		rec.commit(status)
	})
}

func (rec *recorder) WriteHeader(status int) {
	rec.start(status)
	rec.ResponseWriter.WriteHeader(status)
}

func (rec *recorder) Write(b []byte) (int, error) {
	// The wrapped writer gets the status now, even when b is held, so that later
	// status and header changes are ignored as they would be without holding.
	// Net/http sends nothing yet.
	if rec.status == 0 {
		rec.WriteHeader(http.StatusOK)
	}

	if rec.streaming || !bodyAllowed(rec.status) {
		return rec.ResponseWriter.Write(b)
	}

	// Body holds every byte of an answer this small, so it is the buffer too.
	if rec.total+int64(len(b)) <= MaxBody {
		rec.body = append(rec.body, b...)
		rec.total += int64(len(b))

		return len(b), nil
	}

	if err := rec.send(); err != nil {
		return 0, err
	}

	n, err := rec.ResponseWriter.Write(b)
	if n > 0 {
		rec.total += int64(n)

		if room := MaxBody - len(rec.body); room > 0 {
			rec.body = append(rec.body, b[:min(n, room)]...)
		}

		// Nothing is held from here on.
		rec.sent = len(rec.body)
	}

	return n, err
}

// send writes the held bytes through.
func (rec *recorder) send() error {
	if rec.sent == len(rec.body) {
		return nil
	}

	n, err := rec.ResponseWriter.Write(rec.body[rec.sent:])
	rec.sent += n

	return err
}

// bodyAllowed reports whether net/http takes a body with this status.
func bodyAllowed(status int) bool {
	return status != http.StatusNoContent && status != http.StatusNotModified
}

// Flush sends the held bytes and forwards to the wrapped writer, so streaming
// responses are not buffered.
func (rec *recorder) Flush() {
	rec.start(http.StatusOK)
	_ = rec.send() // A broken connection shows up at the next write.
	_ = http.NewResponseController(rec.ResponseWriter).Flush()
}

// Unwrap lets http.ResponseController reach the real writer.
func (rec *recorder) Unwrap() http.ResponseWriter { return rec.ResponseWriter }

// Middleware records every request into the log, except the excluded ones.
// With namespaces set, the namespace comes from the header or the /ns/<id>/
// prefix, which is stripped from the recorded path.
func (l *Log) Middleware(namespaces bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if len(l.buf) == 0 {
				next.ServeHTTP(w, r)

				return
			}

			ns, path, rawPath := "", r.URL.Path, r.URL.RawPath
			if namespaces {
				if id, p, raw, ok := namespace.ResolveRaw(r); ok {
					ns, path, rawPath = id, p, raw
				}
			}

			if excluded(r.Method, path) {
				next.ServeHTTP(w, r)

				return
			}

			received := time.Now()
			ctx, sl := withSlot(r.Context())
			r2 := r.WithContext(ctx)

			var tee *teeBody
			if r.Body != nil && r.Body != http.NoBody {
				tee = &teeBody{ReadCloser: r.Body}
				r2.Body = tee
			}

			var rec *recorder

			// Entries are ordered by completion time, not arrival. A response
			// over MaxBody, or one the handler flushed, may be read by the
			// client before it is added.
			add := func() {
				l.Add(l.build(r, tee, rec, sl, ns, path, rawPath, received))
			}

			rec = &recorder{ResponseWriter: w, commit: func(int) {
				if rec.streaming {
					add()
				}
			}}

			finished := false
			// Deferred without recover, so a panic goes on with its stack.
			// A response that never started keeps status 0, and bytes held
			// when the handler panicked are not sent.
			defer func() {
				if rec.streaming {
					return
				}

				if !finished {
					add()

					return
				}

				rec.start(http.StatusOK)
				add()
				_ = rec.send() // The client is gone if this fails.
			}()

			next.ServeHTTP(rec, r2)

			finished = true
		})
	}
}

// build assembles the entry from the request and what the recorder saw.
func (l *Log) build(r *http.Request, tee *teeBody, rec *recorder, sl *slot, ns, path, rawPath string, received time.Time) Entry {
	var reqBody []byte

	var reqTotal int64
	if tee != nil {
		reqBody, reqTotal = tee.buf, tee.total
	}

	e := Entry{
		Time:            received,
		DurationMs:      float64(time.Since(received)) / float64(time.Millisecond),
		Namespace:       ns,
		Kind:            classify(path),
		Method:          r.Method,
		Path:            path,
		RawPath:         escapedIfDifferent(path, rawPath),
		Query:           redactRawQuery(r.URL.RawQuery),
		Status:          rec.status,
		Streaming:       rec.streaming,
		RequestHeaders:  redactRequestHeaders(r.Header),
		ResponseHeaders: redactResponseHeaders(rec.headers),
	}

	e.RequestBody, e.RequestBodyTruncated = encodeRequestBody(r.Header.Get("Content-Type"), reqBody, reqTotal)
	if !rec.streaming {
		e.ResponseBody, e.ResponseBodyTruncated = encodeResponseBody(rec.headers.Get("Content-Type"), rec.body, rec.total)
	}

	if r.Method == http.MethodPost && path == "/admin0/reset" {
		e.Label = "reset"
	}

	// Only the Management API marks outcomes, apart from a failure rule.
	if outcome, _, _ := sl.get(); outcome == "fault" {
		e.Outcome = outcome
	}

	if e.Kind == KindMgmt {
		e.Outcome, e.ExpectationID, e.NearMisses = sl.get()
		e.NearMisses = redactNearMisses(e.NearMisses, unreliableForm(r.URL.RawQuery), bodyWithheld(e.RequestBody))
		if e.Outcome == "" {
			e.Outcome = "rejected"
		}
	}

	summarize(&e, r, reqBody, reqTotal <= MaxBody && !bodyWithheld(e.RequestBody), rec.body, rec.total <= MaxBody)

	return e
}

// bodyWithheld reports whether the recorded request body is a placeholder
// (withheld or a size marker) rather than content.
func bodyWithheld(raw json.RawMessage) bool {
	return bytes.HasPrefix(raw, []byte(`"[`))
}
