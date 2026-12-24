// Package mgmtapi mounts the spec-driven Management API surface onto chi: one
// generic, bearer-protected handler per Auth0 Management API operation.
package mgmtapi

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog"

	"github.com/sergiught/auth0-mock/internal/bearer"
	"github.com/sergiught/auth0-mock/internal/httperr"
	"github.com/sergiught/auth0-mock/internal/journal"
	"github.com/sergiught/auth0-mock/internal/jwks"
	"github.com/sergiught/auth0-mock/internal/matches"
	"github.com/sergiught/auth0-mock/internal/mgmtstore"
	"github.com/sergiught/auth0-mock/internal/spec"
)

// MountOpts is the parameter object for Mount.
type MountOpts struct {
	Router    chi.Router
	Spec      *spec.Spec
	Validator *spec.Validator
	Store     *matches.Store
	Keys      *jwks.KeySet
	Log       zerolog.Logger
	Strict    bool // SPEC_VALIDATION_STRICT.
	// RequireAudience, when non-empty, makes the bearer middleware reject
	// tokens whose `aud` claim doesn't contain this value. Empty = no
	// audience enforcement (the documented default).
	RequireAudience string
	// RequireScopes makes each operation reject (403 insufficient_scope)
	// tokens carrying none of the scopes its spec entry lists.
	RequireScopes bool
	// EventsHandler replaces the generic stub-driven handler for the
	// subscribe_events operation (GET /events). When non-nil, Mount
	// registers it for that one route behind the bearer check, with
	// registered error stubs consulted first (see eventsHandler). When nil,
	// the generic handler is used (the old behaviour — useful in tests
	// that don't care about the SSE surface).
	EventsHandler http.Handler
	// PasswordTicket answers post_password-change when no stub matches. Nil
	// means 404 no_match, as for any other operation.
	PasswordTicket http.Handler
	// Mgmt is the in-memory Management API store. Nil means off.
	Mgmt *mgmtstore.Store
	// Now supplies the time for {{now}} in templated responses. Nil means
	// time.Now.
	Now func() time.Time
}

// Mount walks the spec and registers one bearer-protected generic handler per
// Management API operation. Canned responses are registered out-of-band via
// the /admin0/expectations control plane, not per-operation siblings.
func Mount(opts MountOpts) error {
	bearerMW := bearer.Middleware(opts.Keys, opts.RequireAudience)

	for op := range opts.Spec.Operations() {
		generic := &GenericHandler{
			Op: op, Validator: opts.Validator, Store: opts.Store,
			Log: opts.Log, Strict: opts.Strict, Now: opts.Now, Mgmt: opts.Mgmt,
		}
		if op.Op.OperationID == spec.PasswordTicketOperationID {
			generic.Fallback = opts.PasswordTicket
		}
		var inner http.Handler = generic
		if opts.EventsHandler != nil && op.Op.OperationID == spec.SubscribeEventsOperationID {
			inner = &eventsHandler{stubs: generic, stream: opts.EventsHandler}
		}
		// The scope check sits between the bearer check and the handler, so it
		// runs after route matching and before any stub can answer.
		if opts.RequireScopes {
			inner = bearer.RequireScopes(spec.OperationScopes(op.Op))(inner)
		}
		handler := bearerMW(inner)
		// A store-handled write may carry a password: flag it for redaction
		// outside the auth checks, so a 401 or 403 does not log it.
		if opts.Mgmt != nil && opts.Mgmt.Handles(op) {
			authed := handler
			handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				journal.MarkRedact(r.Context())
				authed.ServeHTTP(w, r)
			})
		}

		if err := safeHandle(opts.Router, op.Method, op.Template, handler); err != nil {
			if !isRouteConflict(err) {
				return err
			}
			opts.Log.Warn().Str("method", op.Method).Str("path", op.Template).
				Err(err).Msg("skipping incompatible route (spec/chi conflict)")
		}
	}

	// Chi's default NotFound is text/plain "404 page not found", which
	// breaks the consistency of the Auth0 error envelope every other
	// /api/v2/* response uses. Install a JSON-shaped fallback scoped to
	// /api/v2/*, leave other unknown paths to chi's default (those
	// belong to admin0 / auth API mounts that 404 themselves).
	prevNotFound := http.NotFoundHandler()
	opts.Router.NotFound(func(w http.ResponseWriter, r *http.Request) {
		redactWhenStored(opts, r)
		if !strings.HasPrefix(r.URL.Path, "/api/v2/") {
			prevNotFound.ServeHTTP(w, r)
			return
		}
		httperr.WriteMgmt(w, http.StatusNotFound, "Not Found",
			"no Management API operation for "+r.Method+" "+r.URL.Path,
			"unknown_operation")
	})
	// Same treatment for 405 — chi defaults to text/plain there too.
	opts.Router.MethodNotAllowed(func(w http.ResponseWriter, r *http.Request) {
		redactWhenStored(opts, r)
		if !strings.HasPrefix(r.URL.Path, "/api/v2/") {
			http.Error(w, "405 method not allowed", http.StatusMethodNotAllowed)
			return
		}
		httperr.WriteMgmt(w, http.StatusMethodNotAllowed, "Method Not Allowed",
			r.Method+" not supported for "+r.URL.Path,
			"method_not_allowed")
	})

	return nil
}

// isRouteConflict reports whether the error from safeHandle is a chi route
// conflict that should be treated as a soft failure.
func isRouteConflict(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "conflict") ||
		strings.Contains(msg, "existing pattern") ||
		strings.Contains(msg, "duplicate")
}

// safeHandle wraps r.Method and converts panics from duplicate route
// registrations into errors.
func safeHandle(r chi.Router, method, path string, h http.Handler) (err error) {
	defer func() {
		if rec := recover(); rec != nil {
			err = fmt.Errorf("route conflict %s %s: %v", method, path, rec)
		}
	}()
	r.Method(method, path, h)
	return nil
}

// redactWhenStored flags an unrouted /api/v2 request for redaction while the
// store is on: a user write to a path the store does not serve (a trailing
// slash, another case, a method the path lacks) still carries its password.
func redactWhenStored(opts MountOpts, r *http.Request) {
	if opts.Mgmt != nil && strings.HasPrefix(r.URL.Path, "/api/v2/") {
		journal.MarkRedact(r.Context())
	}
}
