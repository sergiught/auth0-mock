package journal

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/sergiught/auth0-mock/internal/matches"
)

const apiPrefix = "/api/v2/"

type slotKey struct{}

type storedKey struct{}

// TrackStored returns a context that MarkStored also flags, and a func that
// reports whether it did. It lets a layer outside the journal (the DEBUG
// dump) learn that the store served a request even when the journal is off.
func TrackStored(ctx context.Context) (context.Context, func() bool) {
	flag := &atomic.Bool{}
	return context.WithValue(ctx, storedKey{}, flag), flag.Load
}

// MarkRedact flags the request's body for password redaction without
// recording an outcome. The handler calls it as soon as it knows the store
// owns the route, so a write that fails validation is redacted too.
func MarkRedact(ctx context.Context) {
	if f, ok := ctx.Value(storedKey{}).(*atomic.Bool); ok {
		f.Store(true)
	}
	if s, ok := ctx.Value(slotKey{}).(*slot); ok {
		s.mu.Lock()
		s.stored = true
		s.mu.Unlock()
	}
}

// slot carries the handler's verdict to the middleware.
type slot struct {
	mu            sync.Mutex
	outcome       Outcome
	expectationID string
	nearMisses    []matches.NearMiss
	stored        bool
}

// MarkMatched records that a stub served the call. ExpectationID is empty
// for the SSE stream. It is a no-op when ctx has no journal slot.
func MarkMatched(ctx context.Context, expectationID string) {
	if s, ok := ctx.Value(slotKey{}).(*slot); ok {
		s.mu.Lock()
		s.outcome, s.expectationID = OutcomeMatched, expectationID
		s.mu.Unlock()
	}
}

// MarkStored records that the in-memory Management API store served the
// call. It is a no-op when ctx has no journal slot.
func MarkStored(ctx context.Context) {
	if f, ok := ctx.Value(storedKey{}).(*atomic.Bool); ok {
		f.Store(true)
	}
	if s, ok := ctx.Value(slotKey{}).(*slot); ok {
		s.mu.Lock()
		s.outcome, s.stored = OutcomeStored, true
		s.mu.Unlock()
	}
}

// MarkNoMatch records that no stub matched, with the closest candidates. It
// is a no-op when ctx has no journal slot.
func MarkNoMatch(ctx context.Context, nearMisses []matches.NearMiss) {
	if s, ok := ctx.Value(slotKey{}).(*slot); ok {
		s.mu.Lock()
		s.outcome, s.nearMisses = OutcomeNoMatch, nearMisses
		s.mu.Unlock()
	}
}

// errReader returns the already-read bytes and then the original read error,
// so downstream handlers see the same failure as without the journal.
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

// Middleware records every /api/v2/ call once its response starts.
func (j *Journal) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(j.buf) == 0 || !strings.HasPrefix(r.URL.Path, apiPrefix) {
			next.ServeHTTP(w, r)
			return
		}
		received := time.Now()
		var body []byte
		if r.Body != nil {
			var err error
			body, err = io.ReadAll(r.Body)
			if err != nil {
				r.Body = io.NopCloser(&errReader{r: bytes.NewReader(body), err: err})
			} else {
				r.Body = io.NopCloser(bytes.NewReader(body))
			}
		}
		s := &slot{outcome: OutcomeRejected}
		r = r.WithContext(context.WithValue(r.Context(), slotKey{}, s))
		rec := &recorder{ResponseWriter: w, commit: func(status int) {
			j.add(buildEntry(r, received, body, status, s))
		}}
		next.ServeHTTP(rec, r)
		rec.once.Do(func() { rec.commit(http.StatusOK) })
	})
}

func buildEntry(r *http.Request, received time.Time, body []byte, status int, s *slot) Entry {
	op := ""
	if rc := chi.RouteContext(r.Context()); rc != nil {
		if p := rc.RoutePattern(); strings.HasPrefix(p, apiPrefix) {
			op = p
		}
	}
	headers := r.Header.Clone()
	for name := range headers {
		if matches.IsRedactedHeader(name) {
			headers[name] = []string{matches.RedactedValue}
		}
	}
	e := Entry{
		ID:         uuid.NewString(),
		ReceivedAt: received,
		Method:     r.Method,
		Path:       r.URL.Path,
		Operation:  op,
		Query:      r.URL.Query(),
		Headers:    headers,
		Status:     status,
	}
	s.mu.Lock()
	e.Outcome, e.ExpectationID, e.NearMisses = s.outcome, s.expectationID, s.nearMisses
	stored := s.stored
	s.mu.Unlock()
	if stored {
		body = RedactStoredBody(body, r.Header.Get("Content-Type"))
		e.Query.Del("password")
	}
	e.Body, e.BodyTruncated = encodeBody(body)
	return e
}

// UnparseableBodyPlaceholder replaces a store-handled request body that
// claims to be JSON but does not parse: a password inside it cannot be
// located safely, so the whole body is withheld.
const UnparseableBodyPlaceholder = "[unparseable body withheld]"

// RedactStoredBody removes a top-level password from a request body the
// store served, as the store keeps it write-only. ContentType decides how
// the body is read: a JSON object loses its password key, a form body its
// password pair. A JSON body that does not parse (malformed, or cut off by
// a size cap) or is not an object is replaced by UnparseableBodyPlaceholder. With no JSON or
// form content type, a body that parses as JSON is treated as JSON, one
// that looks like JSON but does not parse is withheld, and the rest is
// filtered as a form.
func RedactStoredBody(body []byte, contentType string) []byte {
	if looksJSON(body, contentType) {
		return redactJSONBody(body)
	}
	pairs := strings.Split(string(body), "&")
	kept := pairs[:0]
	for _, p := range pairs {
		k, _, _ := strings.Cut(p, "=")
		if name, err := url.QueryUnescape(k); err == nil && name == "password" {
			continue
		}
		kept = append(kept, p)
	}
	return []byte(strings.Join(kept, "&"))
}

// looksJSON reports whether body is to be read as JSON: by content type
// when that names JSON or a form, otherwise by its shape.
func looksJSON(body []byte, contentType string) bool {
	mt, _, _ := mime.ParseMediaType(contentType)
	if mt == "application/json" || strings.HasSuffix(mt, "+json") {
		return true
	}
	if mt == "application/x-www-form-urlencoded" {
		return false
	}
	trimmed := bytes.TrimSpace(body)
	return json.Valid(body) || (len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '['))
}

// redactJSONBody drops the top-level password key, or withholds the body
// when it does not parse.
func redactJSONBody(body []byte) []byte {
	if len(bytes.TrimSpace(body)) == 0 {
		return body
	}
	if !json.Valid(body) {
		return []byte(UnparseableBodyPlaceholder)
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(body, &obj) != nil || obj == nil {
		// Valid JSON that is not an object (an array, a bare value) has no
		// top-level key to drop; a password inside it cannot be located.
		return []byte(UnparseableBodyPlaceholder)
	}
	if _, ok := obj["password"]; !ok {
		return body
	}
	delete(obj, "password")
	out, err := json.Marshal(obj)
	if err != nil {
		return []byte(UnparseableBodyPlaceholder)
	}
	return out
}

// encodeBody stores valid JSON as-is and anything else (or anything cut at
// MaxStoredBody) as a JSON string.
func encodeBody(b []byte) (json.RawMessage, bool) {
	if len(b) == 0 {
		return nil, false
	}
	truncated := len(b) > MaxStoredBody
	if truncated {
		b = b[:MaxStoredBody]
	} else if json.Valid(b) {
		return json.RawMessage(bytes.Clone(b)), false
	}
	raw, _ := json.Marshal(string(b))
	return raw, truncated
}

// recorder commits the journal entry on the first header write, write or
// flush, so long-lived streams are visible while still open.
type recorder struct {
	http.ResponseWriter
	once   sync.Once
	commit func(status int)
}

func (r *recorder) WriteHeader(status int) {
	r.once.Do(func() { r.commit(status) })
	r.ResponseWriter.WriteHeader(status)
}

func (r *recorder) Write(b []byte) (int, error) {
	r.once.Do(func() { r.commit(http.StatusOK) })
	return r.ResponseWriter.Write(b)
}

func (r *recorder) Flush() {
	r.once.Do(func() { r.commit(http.StatusOK) })
	_ = http.NewResponseController(r.ResponseWriter).Flush()
}

func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }
