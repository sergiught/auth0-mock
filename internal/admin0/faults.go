package admin0

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/render"

	"github.com/sergiught/auth0-mock/internal/faults"
	"github.com/sergiught/auth0-mock/internal/httperr"
	"github.com/sergiught/auth0-mock/internal/namespace"
)

// faultRequest is a rule as a client sends it: a faults.Rule without the ID,
// which the mock sets.
type faultRequest struct {
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Match   map[string]string `json:"match"`
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	Body    json.RawMessage   `json:"body"`
	Delay   string            `json:"delay"`
	Drop    bool              `json:"drop"`
	Times   int               `json:"times"`
}

// PostFaultHandler registers a rule that makes an endpoint fail.
type PostFaultHandler struct {
	Store *faults.Store
	// Serves reports whether the mock has path for method. Nil accepts every
	// path.
	Serves func(method, path string) bool
}

func (h *PostFaultHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req faultRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	err := dec.Decode(&req)
	if err == nil {
		if _, end := dec.Token(); !errors.Is(end, io.EOF) {
			err = errors.New("unexpected data after the JSON object")
		}
	}
	if err != nil {
		httperr.WriteMgmt(w, http.StatusBadRequest, "Bad Request", "decode body: "+err.Error(), "invalid_body")
		return
	}
	rule := faults.Rule{
		Method: req.Method, Path: req.Path, Match: req.Match, Status: req.Status,
		Headers: req.Headers, Body: req.Body, Delay: req.Delay, Drop: req.Drop, Times: req.Times,
	}
	if err := rule.Validate(); err != nil {
		httperr.WriteMgmt(w, http.StatusBadRequest, "Bad Request", err.Error(), "invalid_body")
		return
	}
	// A test must always be able to remove its rules.
	if rule.Path == "/admin0" || strings.HasPrefix(rule.Path, "/admin0/") {
		httperr.WriteMgmt(w, http.StatusBadRequest, "Bad Request", "admin routes cannot be made to fail", "invalid_path")
		return
	}
	// The namespace dispatcher sends the probes to the default instance, so a
	// rule for them in a namespace would never apply.
	if namespace.ID(r.Context()) != "" && (rule.Path == "/healthz" || rule.Path == "/readyz") {
		httperr.WriteMgmt(w, http.StatusBadRequest, "Bad Request",
			"/healthz and /readyz always answer from outside namespaces, so add the rule without one", "invalid_path")
		return
	}
	if h.Serves != nil && !h.Serves(rule.Method, rule.Path) {
		target := rule.Path
		if rule.Method != "" {
			target = strings.ToUpper(rule.Method) + " " + target
		}
		httperr.WriteMgmt(w, http.StatusBadRequest, "Bad Request", "the mock does not serve "+target, "invalid_path")
		return
	}
	render.Status(r, http.StatusCreated)
	render.JSON(w, r, h.Store.Add(rule))
}

// ListFaultsHandler returns every rule in registration order.
type ListFaultsHandler struct {
	Store *faults.Store
}

func (h *ListFaultsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	render.JSON(w, r, struct {
		Rules []faults.Rule `json:"rules"`
	}{Rules: h.Store.List()})
}

// DeleteFaultsHandler removes every rule.
type DeleteFaultsHandler struct {
	Store *faults.Store
}

func (h *DeleteFaultsHandler) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	h.Store.Clear()
	w.WriteHeader(http.StatusNoContent)
}

// DeleteFaultByIDHandler removes one rule; an unknown ID is a no-op.
type DeleteFaultByIDHandler struct {
	Store *faults.Store
}

func (h *DeleteFaultByIDHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.Store.Delete(chi.URLParam(r, "id"))
	w.WriteHeader(http.StatusNoContent)
}
