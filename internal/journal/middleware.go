package journal

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/sergiught/auth0-mock/internal/matches"
	"github.com/sergiught/auth0-mock/internal/traffic"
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
	// Operation is used when the request never reached the router.
	operation string
}

// MarkMatched records that a stub served the call. ExpectationID is empty
// for the SSE stream. It is a no-op when ctx has no journal slot.
func MarkMatched(ctx context.Context, expectationID string) {
	if s, ok := ctx.Value(slotKey{}).(*slot); ok {
		s.mu.Lock()
		s.outcome, s.expectationID = OutcomeMatched, expectationID
		s.mu.Unlock()
	}

	traffic.MarkOutcome(ctx, string(OutcomeMatched), expectationID, nil)
}

// MarkStored records that the in-memory Management API store served the
// call, with any matching stub it answered ahead of. It is a no-op when ctx
// has no journal slot.
func MarkStored(ctx context.Context, skipped ...matches.NearMiss) {
	if f, ok := ctx.Value(storedKey{}).(*atomic.Bool); ok {
		f.Store(true)
	}
	if s, ok := ctx.Value(slotKey{}).(*slot); ok {
		s.mu.Lock()
		s.outcome, s.nearMisses, s.stored = OutcomeStored, skipped, true
		s.mu.Unlock()
	}

	traffic.MarkOutcome(ctx, string(OutcomeStored), "", skipped)
}

// MarkNoMatch records that no stub matched, with the closest candidates. It
// is a no-op when ctx has no journal slot.
func MarkNoMatch(ctx context.Context, nearMisses []matches.NearMiss) {
	if s, ok := ctx.Value(slotKey{}).(*slot); ok {
		s.mu.Lock()
		s.outcome, s.nearMisses = OutcomeNoMatch, nearMisses
		s.mu.Unlock()
	}

	traffic.MarkOutcome(ctx, string(OutcomeNoMatch), "", nearMisses)
}

// MarkFault records that a failure rule took the call. Operation names the
// OpenAPI path template, for a call that never reached the router. It is safe
// to call when ctx has no journal slot.
func MarkFault(ctx context.Context, operation string) {
	if s, ok := ctx.Value(slotKey{}).(*slot); ok {
		s.mu.Lock()
		s.outcome, s.operation = OutcomeFault, operation
		s.mu.Unlock()
	}

	traffic.MarkOutcome(ctx, string(OutcomeFault), "", nil)
}

// errReader returns the already-read bytes and then the original read error,
// so downstream handlers see the same failure as if the body was never read.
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

// ReadBody reads the whole request body and puts it back for the next reader.
// After a read error it returns the bytes read so far with the error, and the
// next reader gets the same two.
func ReadBody(r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		r.Body = io.NopCloser(&errReader{r: bytes.NewReader(body), err: err})
	} else {
		r.Body = io.NopCloser(bytes.NewReader(body))
	}
	return body, err
}

// Middleware records every /api/v2/ call once its response starts, or with
// status 0 when the handler panics before that.
func (j *Journal) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(j.buf) == 0 || !strings.HasPrefix(r.URL.Path, apiPrefix) {
			next.ServeHTTP(w, r)
			return
		}
		received := time.Now()
		// A read error is left for the handler: what was read is recorded.
		body, _ := ReadBody(r)
		s := &slot{outcome: OutcomeRejected}
		r = r.WithContext(context.WithValue(r.Context(), slotKey{}, s))
		rec := &recorder{ResponseWriter: w, commit: func(status int) {
			j.add(buildEntry(r, received, body, status, s))
		}}
		finished := false
		// Deferred without recover, so a panic goes on with its stack.
		defer func() {
			status := http.StatusOK
			if !finished {
				status = 0
			}
			rec.once.Do(func() { rec.commit(status) })
		}()
		next.ServeHTTP(rec, r)
		finished = true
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
	if e.Operation == "" {
		e.Operation = s.operation
	}
	s.mu.Unlock()
	if stored {
		body = RedactStoredBody(body)
		for k := range e.Query {
			if strings.EqualFold(k, "password") {
				delete(e.Query, k)
			}
		}
	}
	e.Body, e.BodyTruncated = encodeBody(body)
	return e
}

// UnparseableBodyPlaceholder replaces a store-handled request body that
// cannot be sanitized: a password inside it cannot be located safely, so
// the whole body is withheld.
const UnparseableBodyPlaceholder = "[unparseable body withheld]"

// RedactStoredBody removes the password from a request body the store
// served, as the store keeps it write-only. The Management API takes only
// JSON, so a body that parses as a JSON object or array loses its password
// keys at any depth, and anything else (a form, truncated or multipart
// data, plain text, a bare JSON value) is replaced by
// UnparseableBodyPlaceholder. An empty body has nothing to hide.
func RedactStoredBody(body []byte) []byte {
	if len(body) == 0 {
		return body
	}
	if json.Valid(body) {
		return redactJSONBody(body)
	}
	return []byte(UnparseableBodyPlaceholder)
}

// redactJSONBody drops every password key, at any depth and inside arrays.
// A bare JSON value has no key to drop, so it is withheld.
func redactJSONBody(body []byte) []byte {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return []byte(UnparseableBodyPlaceholder)
	}
	switch v.(type) {
	case map[string]any, []any:
	default:
		return []byte(UnparseableBodyPlaceholder)
	}
	out, err := json.Marshal(dropPasswords(v))
	if err != nil {
		return []byte(UnparseableBodyPlaceholder)
	}
	return out
}

func dropPasswords(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			if strings.EqualFold(k, "password") {
				delete(x, k)
				continue
			}
			x[k] = dropPasswords(e)
		}
	case []any:
		for i, e := range x {
			x[i] = dropPasswords(e)
		}
	}
	return v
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
