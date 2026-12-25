// Package admin0 exposes the mock's control-plane endpoints under /admin0/*.
//
// These endpoints are NEVER authenticated — they're meant for test setup and
// teardown from outside the bearer-protected Mgmt API surface.
package admin0

import (
	"context"
	"maps"
	"net/http"
	"net/url"
	"slices"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/render"

	"github.com/sergiught/auth0-mock/internal/authorizeerr"
	"github.com/sergiught/auth0-mock/internal/claims"
	"github.com/sergiught/auth0-mock/internal/clock"
	"github.com/sergiught/auth0-mock/internal/faults"
	"github.com/sergiught/auth0-mock/internal/httperr"
	"github.com/sergiught/auth0-mock/internal/journal"
	"github.com/sergiught/auth0-mock/internal/jwks"
	"github.com/sergiught/auth0-mock/internal/matches"
	"github.com/sergiught/auth0-mock/internal/mfa"
	"github.com/sergiught/auth0-mock/internal/mgmtstore"
	"github.com/sergiught/auth0-mock/internal/pathparam"
	"github.com/sergiught/auth0-mock/internal/permissions"
	"github.com/sergiught/auth0-mock/internal/seed"
	"github.com/sergiught/auth0-mock/internal/session"
	"github.com/sergiught/auth0-mock/internal/spec"
	"github.com/sergiught/auth0-mock/internal/traffic"
)

// Deps groups the in-memory stores admin0 controls.
type Deps struct {
	Matches       *matches.Store
	Claims        *claims.Store
	ClaimMappings *claims.MappingStore
	// Sessions is cleared by /admin0/reset. Nil is fine.
	Sessions *session.Store
	// AuthorizeErrors holds the /authorize failure rules. Nil is defaulted
	// to an empty store by Mount.
	AuthorizeErrors *authorizeerr.Store
	// Faults holds the /admin0/faults rules. Nil is defaulted to an empty
	// store by Mount.
	Faults *faults.Store
	// Serves reports whether the mock has path for method ("" = any method),
	// to refuse a failure rule that would never apply. Nil accepts every path.
	Serves      func(method, path string) bool
	Permissions *permissions.Store
	MFA         *mfa.Store
	// Mgmt is the in-memory Management API store, cleared by /admin0/reset.
	// Nil is fine.
	Mgmt      *mgmtstore.Store
	Validator *spec.Validator
	Clock     *clock.Controlled
	// Keys is rotated by /admin0/signing-key/rotate and put back to the boot
	// key by /admin0/reset. Nil leaves the route out.
	Keys *jwks.KeySet
	// Seed is the loaded SEED_FILE. Nil means no seed: reset wipes everything.
	Seed *seed.Manager
	// SeedTemplate is the shared seed a Seed-less store set (a namespace)
	// resets back to. Used only when Seed is nil.
	SeedTemplate *seed.Manager
	// Events is the SSE hub for POST /admin0/events. Nil is fine for
	// admin0 tests that don't exercise the events surface — the route
	// only registers when both Events and Validator are non-nil, and
	// reset's shutdown call is skipped.
	Events EventsPublisher

	// Journal backs /admin0/journal*. Nil is defaulted to a disabled
	// journal (size 0) by Mount.
	Journal *journal.Journal

	// Traffic backs /admin0/traffic*. Nil is defaulted to a disabled log
	// (size 0) by Mount.
	Traffic *traffic.Log
}

// Mount registers every /admin0/* route on r.
func Mount(r chi.Router, d Deps) {
	// Same off-by-default safety net as router.New: direct Mount callers
	// (tests commonly pass partial Deps) get working, empty mapping routes
	// instead of handlers over a nil store that panic when hit. The
	// composition root (router.New) defaults the store *before* Mount so
	// the token endpoint shares the same instance; one defaulted here is
	// reachable only from the admin surface, which is exactly what an
	// admin0-only mount needs.
	if d.Journal == nil {
		d.Journal = journal.New(0)
	}
	if d.Traffic == nil {
		d.Traffic = traffic.New(0)
	}
	if d.ClaimMappings == nil {
		d.ClaimMappings = claims.NewMappingStore()
	}
	if d.AuthorizeErrors == nil {
		d.AuthorizeErrors = authorizeerr.NewStore()
	}
	if d.Faults == nil {
		d.Faults = faults.NewStore()
	}
	if d.Seed != nil {
		d.Seed.Bind(func(ctx context.Context) { wipe(ctx, d) })
	}

	r.Method(http.MethodGet, "/admin0/journal", &ListJournalHandler{Journal: d.Journal})
	r.Method(http.MethodGet, "/admin0/journal/unmatched", &ListUnmatchedJournalHandler{Journal: d.Journal})
	r.Method(http.MethodDelete, "/admin0/journal", &DeleteJournalHandler{Journal: d.Journal})
	r.Method(http.MethodGet, "/admin0/traffic", &ListTrafficHandler{Log: d.Traffic})
	r.Method(http.MethodGet, "/admin0/traffic/stream", &StreamTrafficHandler{Log: d.Traffic})
	r.Method(http.MethodDelete, "/admin0/traffic", &DeleteTrafficHandler{Log: d.Traffic})
	r.Method(http.MethodPost, "/admin0/reset", &ResetHandler{Deps: d})
	r.Method(http.MethodGet, "/admin0/export", &ExportHandler{Deps: d})
	r.Method(http.MethodPost, "/admin0/expectations", &PostExpectationHandler{Store: d.Matches, Validator: d.Validator})
	r.Method(http.MethodGet, "/admin0/expectations", &ListExpectationsHandler{Store: d.Matches})
	r.Method(http.MethodDelete, "/admin0/expectations", &DeleteExpectationsHandler{Store: d.Matches})
	// Per-ID GET / DELETE for the SDK's RegisteredExpectation handle
	// (Hits() / Clear() respectively).
	r.Method(http.MethodGet, "/admin0/expectations/{id}", &GetExpectationByIDHandler{Store: d.Matches})
	r.Method(http.MethodDelete, "/admin0/expectations/{id}", &DeleteExpectationByIDHandler{Store: d.Matches})

	r.Method(http.MethodGet, "/admin0/claims", &GetClaimsHandler{Store: d.Claims})
	r.Method(http.MethodPut, "/admin0/claims", &PutClaimsHandler{Store: d.Claims})
	r.Method(http.MethodDelete, "/admin0/claims", &DeleteClaimsHandler{Store: d.Claims})

	r.Method(http.MethodGet, "/admin0/claims/mappings", &GetClaimMappingsHandler{Store: d.ClaimMappings})
	r.Method(http.MethodPut, "/admin0/claims/mappings", &PutClaimMappingsHandler{Store: d.ClaimMappings})
	r.Method(http.MethodDelete, "/admin0/claims/mappings", &DeleteClaimMappingsHandler{Store: d.ClaimMappings})

	r.Method(http.MethodGet, "/admin0/claims/id-token", &GetIDTokenClaimsHandler{Store: d.Claims})
	r.Method(http.MethodPut, "/admin0/claims/id-token", &PutIDTokenClaimsHandler{Store: d.Claims})
	r.Method(http.MethodDelete, "/admin0/claims/id-token", &DeleteIDTokenClaimsHandler{Store: d.Claims})
	r.Method(http.MethodGet, "/admin0/claims/users", &ListClaimsUsersHandler{Store: d.Claims})
	r.Method(http.MethodGet, "/admin0/claims/users/{user}", &GetClaimsUserHandler{Store: d.Claims})
	r.Method(http.MethodPut, "/admin0/claims/users/{user}", &PutClaimsUserHandler{Store: d.Claims})
	r.Method(http.MethodDelete, "/admin0/claims/users/{user}", &DeleteClaimsUserHandler{Store: d.Claims})

	r.Method(http.MethodPost, "/admin0/authorize-errors", &PostAuthorizeErrorHandler{Store: d.AuthorizeErrors})
	r.Method(http.MethodGet, "/admin0/authorize-errors", &ListAuthorizeErrorsHandler{Store: d.AuthorizeErrors})
	r.Method(http.MethodDelete, "/admin0/authorize-errors", &DeleteAuthorizeErrorsHandler{Store: d.AuthorizeErrors})
	r.Method(http.MethodDelete, "/admin0/authorize-errors/{id}", &DeleteAuthorizeErrorByIDHandler{Store: d.AuthorizeErrors})

	r.Method(http.MethodPost, "/admin0/faults", &PostFaultHandler{Store: d.Faults, Serves: d.Serves})
	r.Method(http.MethodGet, "/admin0/faults", &ListFaultsHandler{Store: d.Faults})
	r.Method(http.MethodDelete, "/admin0/faults", &DeleteFaultsHandler{Store: d.Faults})
	r.Method(http.MethodDelete, "/admin0/faults/{id}", &DeleteFaultByIDHandler{Store: d.Faults})

	r.Method(http.MethodGet, "/admin0/permissions", &GetAllPermissionsHandler{Store: d.Permissions})
	r.Method(http.MethodDelete, "/admin0/permissions", &DeleteAllPermissionsHandler{Store: d.Permissions})
	// Audiences are often URLs (e.g. "https://api.example.com/") that contain
	// slashes. Chi's single-segment "{audience}" param won't match those, so
	// we use a catch-all wildcard.
	r.Method(http.MethodGet, "/admin0/permissions/*", &GetPermissionsHandler{Store: d.Permissions})
	r.Method(http.MethodPut, "/admin0/permissions/*", &PutPermissionsHandler{Store: d.Permissions})
	r.Method(http.MethodDelete, "/admin0/permissions/*", &DeletePermissionsHandler{Store: d.Permissions})

	r.Method(http.MethodGet, "/admin0/mfa-required", &GetMFARequiredHandler{Store: d.MFA})
	r.Method(http.MethodPut, "/admin0/mfa-required", &PutMFARequiredHandler{Store: d.MFA})
	r.Method(http.MethodGet, "/admin0/mfa/users", &ListMFAUsersHandler{Store: d.MFA})
	r.Method(http.MethodGet, "/admin0/mfa/users/{user}", &GetMFAUserHandler{Store: d.MFA})
	r.Method(http.MethodPut, "/admin0/mfa/users/{user}", &PutMFAUserHandler{Store: d.MFA})
	r.Method(http.MethodDelete, "/admin0/mfa/users/{user}", &DeleteMFAUserHandler{Store: d.MFA})

	r.Method(http.MethodGet, "/admin0/clock", &GetClockHandler{Clock: d.Clock})
	r.Method(http.MethodPut, "/admin0/clock", &PutClockHandler{Clock: d.Clock})
	r.Method(http.MethodPost, "/admin0/clock/advance", &AdvanceClockHandler{Clock: d.Clock})
	r.Method(http.MethodDelete, "/admin0/clock", &DeleteClockHandler{Clock: d.Clock})

	if d.Keys != nil {
		r.Method(http.MethodPost, "/admin0/signing-key/rotate", &RotateSigningKeyHandler{Keys: d.Keys})
	}

	if d.Events != nil {
		r.Method(http.MethodGet, "/admin0/events/subscribers", &GetEventSubscribersHandler{Events: d.Events})
		r.Method(http.MethodPost, "/admin0/events/expire", &ExpireEventsHandler{Events: d.Events})
	}
	if d.Events != nil && d.Validator != nil {
		r.Method(http.MethodPost, "/admin0/events", &PostEventsHandler{
			Events: d.Events, Validator: d.Validator,
		})
	}
}

// ResetHandler wipes every store admin0 governs: registered matches, custom
// claims (of access tokens, ID tokens and single users), claim mappings,
// remembered user sessions, authorize error rules, failure rules, per-audience
// permissions, and the MFA flag; it also restores the clock to real mode, goes
// back to the boot signing key and resets the SSE events hub (drains
// subscribers, clears the replay buffer, zeroes counters).
type ResetHandler struct {
	Deps Deps
}

func (h *ResetHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q, ok := strictQuery(w, r)
	if !ok {
		return
	}
	keep := true
	if q.Has("keep_seed") {
		if keep, ok = parseFlag(q.Get("keep_seed")); !ok {
			httperr.WriteMgmt(w, http.StatusBadRequest, "Bad Request",
				"keep_seed must be true or false", "invalid_query")
			return
		}
	}
	if h.Deps.Seed != nil {
		h.Deps.Seed.Reset(r.Context(), keep)
	} else {
		// Not atomic against concurrent requests to this store set, unlike Manager.Reset, which holds its lock across wipe and apply.
		wipe(r.Context(), h.Deps)
		if keep && h.Deps.SeedTemplate != nil {
			h.Deps.SeedTemplate.ApplyTo(seed.Stores{
				Matches:       h.Deps.Matches,
				Claims:        h.Deps.Claims,
				ClaimMappings: h.Deps.ClaimMappings,
				Permissions:   h.Deps.Permissions,
				MFA:           h.Deps.MFA,
				Mgmt:          h.Deps.Mgmt,
			})
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// wipe clears every store admin0 governs; reset runs it with or without a seed.
func wipe(ctx context.Context, d Deps) {
	if d.Matches != nil {
		d.Matches.ResetAll()
	}
	if d.Claims != nil {
		d.Claims.Reset()
	}
	if d.ClaimMappings != nil {
		d.ClaimMappings.Clear()
	}
	if d.Sessions != nil {
		d.Sessions.Clear()
	}
	if d.AuthorizeErrors != nil {
		d.AuthorizeErrors.Clear()
	}
	if d.Faults != nil {
		d.Faults.Clear()
	}
	if d.Permissions != nil {
		d.Permissions.Clear()
	}
	if d.MFA != nil {
		d.MFA.Reset()
	}
	if d.Mgmt != nil {
		d.Mgmt.Clear()
	}
	if d.Journal != nil {
		d.Journal.Clear()
	}
	if d.Clock != nil {
		d.Clock.Reset()
	}
	if d.Keys != nil {
		d.Keys.Reset()
	}
	if d.Events != nil {
		// Drain every open SSE subscriber and clear the replay
		// buffer so the next test starts fresh. The hub stays
		// functional after Reset (unlike Shutdown, which permanently
		// closes it). Errors are ignored: by the time reset fires the
		// test verdict is usually decided and a failing reset
		// shouldn't mask the original failure.
		_ = d.Events.Reset(ctx)
	}
}

// --- mfa ------------------------------------------------------------------.

type mfaRequiredBody struct {
	Required bool `json:"required"`
}

// GetMFARequiredHandler reports whether the password and password-realm grants
// currently demand MFA step-up. With LOGIN_PAGE on, the login page and
// /activate ask for a second factor too.
type GetMFARequiredHandler struct {
	Store *mfa.Store
}

func (h *GetMFARequiredHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	render.JSON(w, r, mfaRequiredBody{Required: h.Store.IsRequired()})
}

// PutMFARequiredHandler toggles MFA enforcement at runtime. Body: {"required":true|false}.
type PutMFARequiredHandler struct {
	Store *mfa.Store
}

func (h *PutMFARequiredHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body mfaRequiredBody
	if err := decodeStrict(r, &body); err != nil {
		httperr.WriteMgmt(w, http.StatusBadRequest, "Bad Request", "decode body: "+err.Error(), "invalid_body")
		return
	}
	h.Store.SetRequired(body.Required)
	w.WriteHeader(http.StatusNoContent)
}

// --- claims ----------------------------------------------------------------.

// GetClaimsHandler returns the per-process custom-claim map.
type GetClaimsHandler struct {
	Store *claims.Store
}

func (h *GetClaimsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	render.JSON(w, r, h.Store.Get())
}

// PutClaimsHandler replaces the per-process custom-claim map with the JSON
// object in the request body.
type PutClaimsHandler struct {
	Store *claims.Store
}

func (h *PutClaimsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := decodeStrict(r, &body); err != nil {
		httperr.WriteMgmt(w, http.StatusBadRequest, "Bad Request", "decode body: "+err.Error(), "invalid_body")
		return
	}
	h.Store.Set(body)
	w.WriteHeader(http.StatusNoContent)
}

// DeleteClaimsHandler clears every custom claim.
type DeleteClaimsHandler struct {
	Store *claims.Store
}

func (h *DeleteClaimsHandler) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	h.Store.Clear()
	w.WriteHeader(http.StatusNoContent)
}

// --- claim mappings ----------------------------------------------------------.

// GetClaimMappingsHandler returns the request-parameter → claim-name map that
// /oauth/token projects into minted tokens.
type GetClaimMappingsHandler struct {
	Store *claims.MappingStore
}

func (h *GetClaimMappingsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	render.JSON(w, r, h.Store.Get())
}

// PutClaimMappingsHandler replaces the mapping with the JSON object in the
// request body ({"<request parameter>": "<claim name>", ...}). An empty
// object turns the projection off.
type PutClaimMappingsHandler struct {
	Store *claims.MappingStore
}

func (h *PutClaimMappingsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body map[string]string
	if err := decodeStrict(r, &body); err != nil {
		httperr.WriteMgmt(w, http.StatusBadRequest, "Bad Request", "decode body: "+err.Error(), "invalid_body")
		return
	}
	h.Store.Set(body)
	w.WriteHeader(http.StatusNoContent)
}

// DeleteClaimMappingsHandler clears every mapping.
type DeleteClaimMappingsHandler struct {
	Store *claims.MappingStore
}

func (h *DeleteClaimMappingsHandler) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	h.Store.Clear()
	w.WriteHeader(http.StatusNoContent)
}

// --- permissions -----------------------------------------------------------.

// GetAllPermissionsHandler returns the full per-audience permission map.
type GetAllPermissionsHandler struct {
	Store *permissions.Store
}

func (h *GetAllPermissionsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	render.JSON(w, r, h.Store.All())
}

// DeleteAllPermissionsHandler removes every audience's permissions.
type DeleteAllPermissionsHandler struct {
	Store *permissions.Store
}

func (h *DeleteAllPermissionsHandler) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	h.Store.Clear()
	w.WriteHeader(http.StatusNoContent)
}

// audienceParam reads the audience from the path. It writes a 400 and returns
// false when the escape is malformed.
func audienceParam(w http.ResponseWriter, r *http.Request) (string, bool) {
	audience, err := pathparam.Get(r, "*")
	if err != nil {
		httperr.WriteMgmt(w, http.StatusBadRequest, "Bad Request", "invalid audience: "+err.Error(), "invalid_body")
		return "", false
	}
	return audience, true
}

// GetPermissionsHandler returns the permissions registered for one audience.
type GetPermissionsHandler struct {
	Store *permissions.Store
}

func (h *GetPermissionsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	audience, ok := audienceParam(w, r)
	if !ok {
		return
	}
	perms := h.Store.Get(audience)
	if perms == nil {
		perms = []string{}
	}
	render.JSON(w, r, perms)
}

// PutPermissionsHandler sets the permissions for one audience to the JSON
// array in the request body.
type PutPermissionsHandler struct {
	Store *permissions.Store
}

func (h *PutPermissionsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	audience, ok := audienceParam(w, r)
	if !ok {
		return
	}
	var perms []string
	if err := decodeStrict(r, &perms); err != nil {
		httperr.WriteMgmt(w, http.StatusBadRequest, "Bad Request", "decode body: "+err.Error(), "invalid_body")
		return
	}
	h.Store.Set(audience, perms)
	w.WriteHeader(http.StatusNoContent)
}

// DeletePermissionsHandler clears the permissions for one audience.
type DeletePermissionsHandler struct {
	Store *permissions.Store
}

func (h *DeletePermissionsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	audience, ok := audienceParam(w, r)
	if !ok {
		return
	}
	h.Store.Delete(audience)
	w.WriteHeader(http.StatusNoContent)
}

// strictQuery parses the request's query string and writes a 400 when it is
// malformed (a bad escape or a ; separator) or names a parameter twice.
// The standard Query drops a bad pair and Get keeps only the first value, either of
// which would quietly turn a request into one with the default settings.
func strictQuery(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		httperr.WriteMgmt(w, http.StatusBadRequest, "Bad Request",
			"malformed query string", "invalid_query")
		return nil, false
	}
	for _, k := range slices.Sorted(maps.Keys(q)) {
		if len(q[k]) > 1 {
			httperr.WriteMgmt(w, http.StatusBadRequest, "Bad Request",
				k+" is given more than once", "invalid_query")
			return nil, false
		}
	}
	return q, true
}

// parseFlag reads a boolean query parameter. Only "true" and "false" are
// accepted, so a stray value like 0 gets a 400 instead of acting.
func parseFlag(v string) (value, ok bool) {
	switch v {
	case "true":
		return true, true
	case "false":
		return false, true
	}
	return false, false
}
