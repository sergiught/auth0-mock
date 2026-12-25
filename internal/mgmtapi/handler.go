package mgmtapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/sergiught/auth0-mock/internal/httperr"
	"github.com/sergiught/auth0-mock/internal/journal"
	"github.com/sergiught/auth0-mock/internal/matches"
	"github.com/sergiught/auth0-mock/internal/mgmtstore"
	"github.com/sergiught/auth0-mock/internal/spec"
	"github.com/sergiught/auth0-mock/internal/stubpath"
	"github.com/sergiught/auth0-mock/internal/tmpl"
)

// GenericHandler is the main spec-driven handler for a Management API operation.
type GenericHandler struct {
	Op        spec.Operation
	Validator *spec.Validator
	Store     *matches.Store
	Log       zerolog.Logger
	Strict    bool
	// Mgmt is the in-memory Management API store. Nil means off.
	Mgmt *mgmtstore.Store
	// Now supplies the time for {{now}} in templated responses. Nil means
	// time.Now.
	Now func() time.Time
	// Fallback answers when no stub matches. Nil means 404 no_match.
	Fallback http.Handler
}

func (h *GenericHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// A store-handled write may carry a write-only password; flag it for
	// redaction before the body is read, so a body-read failure (such as
	// one over the size cap) is redacted too.
	storeHandles := h.Mgmt != nil && h.Mgmt.Handles(h.Op)
	if storeHandles {
		journal.MarkRedact(r.Context())
	}

	// 0. Buffer the request body once: an HTTP body stream is read-once, and
	//    both spec validation and request-matcher comparison need it.
	var body []byte
	if r.Body != nil && r.ContentLength != 0 {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			httperr.WriteMgmt(w, http.StatusBadRequest, "Bad Request", "read body: "+err.Error(), "invalid_request")
			return
		}
		_ = r.Body.Close()
		body = b
		r.Body = io.NopCloser(bytes.NewReader(body))
	}

	// 1. Validate request against spec.
	if err := h.Validator.ValidateRequest(r, h.Op); err != nil {
		// Kin-openapi's err.Error() is multi-line with embedded
		// Schema/Value blocks — useful for the operator at debug
		// level, terrible for the wire response. ConciseValidationError
		// trims to "<field>: <reason>".
		// The raw error embeds the offending value, which for a store
		// route may be a password; log the concise form there.
		var logErr = err
		if storeHandles {
			logErr = errors.New(conciseValidationError(err))
		}
		h.Log.Debug().
			Str("op", h.Op.Op.OperationID).
			Err(logErr).
			Msg("request failed spec validation")
		httperr.WriteMgmt(w, http.StatusBadRequest, "Bad Request",
			conciseValidationError(err), "invalid_request")
		return
	}
	// 2. Find a registered expectation for this request.
	req := matches.MatchableRequest{
		Query:   r.URL.Query(),
		Headers: r.Header,
		Body:    body,
	}
	path := stubpath.Canonical(r.URL.EscapedPath())
	if storeHandles {
		// A stub registered with override wins over the store.
		if exp := h.Store.FindOverride(r.Method, path, h.Op.Template, req); exp != nil {
			h.respond(w, r, exp, body)
			return
		}
		journal.MarkStored(r.Context(), h.skippedStub(r, req)...)
		h.Mgmt.Serve(w, r, h.Op, body)
		return
	}
	exp := h.Store.Find(r.Method, path, h.Op.Template, req)
	if exp == nil && h.Fallback != nil {
		journal.MarkStored(r.Context())
		// Validation wrote the schema defaults into the body; hand on what was sent.
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		h.Fallback.ServeHTTP(w, r)
		return
	}
	if exp == nil {
		// TemplateOf runs under the store's read lock; Resolve never
		// calls back into the store.
		templateOf := func(method, path string) string {
			op, err := h.Validator.Resolve(method, path)
			if err != nil {
				return ""
			}
			return op.Template
		}
		nm := h.Store.NearMisses(r.Method, path, h.Op.Template, req, templateOf)
		journal.MarkNoMatch(r.Context(), nm)
		httperr.WriteMgmt(w, http.StatusNotFound, "Not Found",
			noMatchMessage(r.Method, path, h.Op.Template, nm), "no_match")
		return
	}
	h.respond(w, r, exp, body)
}

// skippedStub warns about the stub that would have answered r had the store
// not come first, and returns it as a near miss lacking override. It returns
// nil when no stub matches.
func (h *GenericHandler) skippedStub(r *http.Request, req matches.MatchableRequest) []matches.NearMiss {
	path := stubpath.Canonical(r.URL.EscapedPath())
	exp := h.Store.Peek(r.Method, path, h.Op.Template, req)
	// An override stub here was registered after FindOverride looked.
	if exp == nil || exp.Override {
		return nil
	}

	h.Log.Warn().Str("method", r.Method).Str("path", path).Str("expectation_id", exp.ID).
		Msg(`MGMT_STORE answered instead of a matching stub; add "override": true to the stub to let it answer`)

	return []matches.NearMiss{{
		ExpectationID: exp.ID, Method: exp.Method, Path: exp.Path,
		Differences: []matches.Difference{{Field: "override", Reason: "missing", Want: json.RawMessage("true")}},
	}}
}

// noMatchMessage explains a no_match 404: which fields of the closest stub
// differed, or that nothing is registered for the operation.
func noMatchMessage(method, path, opTemplate string, nm []matches.NearMiss) string {
	msg := "no registered match for " + method + " " + path
	if len(nm) == 0 {
		return msg + "; no stubs registered for " + method + " " + opTemplate
	}
	const maxShown = 3
	diffs := nm[0].Differences
	fields := make([]string, 0, maxShown)
	for _, d := range diffs[:min(len(diffs), maxShown)] {
		fields = append(fields, d.Field)
	}
	msg += "; closest stub differed on " + strings.Join(fields, ", ")
	if len(diffs) > maxShown {
		msg += ", …"
	}
	return msg
}

// respond writes a matched expectation's canned response.
// A templated response is rendered first, from the request's path and body.
func (h *GenericHandler) respond(w http.ResponseWriter, r *http.Request, exp *matches.Expectation, body []byte) {
	journal.MarkMatched(r.Context(), exp.ID)
	res := exp.Served()
	if t := res.Tmpl(); t != nil {
		now := h.Now
		if now == nil {
			now = time.Now
		}
		rb, rh, err := t.Render(tmpl.Vars{
			UUID: uuid.NewString(),
			Now:  now().UTC(),
			Path: tmpl.PathValues(h.Op.Template, r.URL.EscapedPath()),
			Body: body,
		})
		if err != nil {
			h.Log.Error().
				Str("op", h.Op.Op.OperationID).
				Int("status", res.Status).
				Err(err).
				Msg("templated response failed to render")
			httperr.WriteMgmt(w, http.StatusInternalServerError, "Internal Server Error",
				"templated response failed to render: "+err.Error(), "invalid_template")
			return
		}
		if rb != nil {
			res.Body = rb
		}
		res.Headers = rh
	}
	// 3. Defense-in-depth response validation.
	if err := h.Validator.ValidateResponse(h.Op, res.Status, res.Headers, res.Body); err != nil {
		h.Log.Error().
			Str("op", h.Op.Op.OperationID).
			Int("status", res.Status).
			Err(err).
			Msg("registered match violates response schema")
		if h.Strict {
			httperr.WriteMgmt(w, http.StatusInternalServerError, "Internal Server Error",
				"registered match violates schema: "+err.Error(), "invalid_match")
			return
		}
	}
	// 4. Write the registered response.
	for k, v := range res.Headers {
		// Vary is additive so the CORS middleware's Vary: Origin survives.
		if http.CanonicalHeaderKey(k) == "Vary" {
			w.Header().Add(k, v)
			continue
		}
		w.Header().Set(k, v)
	}
	if w.Header().Get("Content-Type") == "" {
		w.Header().Set("Content-Type", "application/json")
	}
	w.WriteHeader(res.Status)
	if _, err := w.Write(res.Body); err != nil { //nolint:gosec // res.Body is operator-supplied stub content registered via /admin0/expectations; faithfully echoing it is the entire point of the mock
		h.Log.Debug().
			Err(err).
			Str("op", h.Op.Op.OperationID).
			Msg("write failed (client likely gone)")
	}
}

// eventsHandler serves GET /events: a registered error stub when one
// matches the request, otherwise the live SSE stream. Registration
// refuses success stubs for this route, so a stub can only ever stand in
// for a failure — the stream stays the one source of 200s.
//
// Stubs are looked up before stream runs its own resume checks, so a
// stub can answer a request the stream would have accepted or refused
// differently — e.g. a 410 matched on a Last-Event-ID header.
type eventsHandler struct {
	stubs  *GenericHandler
	stream http.Handler
}

func (h *eventsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	exp := h.stubs.Store.Find(r.Method, stubpath.Canonical(r.URL.EscapedPath()), h.stubs.Op.Template, matches.MatchableRequest{
		Query:   r.URL.Query(),
		Headers: r.Header,
	})
	if exp == nil {
		h.stream.ServeHTTP(&markOn2xx{ResponseWriter: w, ctx: r.Context()}, r)
		return
	}
	h.stubs.respond(w, r, exp, nil)
}

// markOn2xx marks the request matched only when the stream answers 2xx, so
// its own 4xx/410 refusals stay unmarked (recorded as rejected). The mark is
// made before the first write is delegated because the journal commits on it.
type markOn2xx struct {
	http.ResponseWriter
	ctx   context.Context
	wrote bool
}

func (m *markOn2xx) WriteHeader(code int) {
	if !m.wrote {
		m.wrote = true
		if code >= 200 && code < 300 {
			journal.MarkMatched(m.ctx, "")
		}
	}
	m.ResponseWriter.WriteHeader(code)
}

func (m *markOn2xx) Write(b []byte) (int, error) {
	if !m.wrote {
		m.WriteHeader(http.StatusOK)
	}
	return m.ResponseWriter.Write(b)
}

func (m *markOn2xx) Flush() {
	if !m.wrote {
		m.WriteHeader(http.StatusOK)
	}
	_ = http.NewResponseController(m.ResponseWriter).Flush()
}

func (m *markOn2xx) Unwrap() http.ResponseWriter { return m.ResponseWriter }
